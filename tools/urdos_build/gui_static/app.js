/* SPDX-License-Identifier: GPL-3.0-or-later
 * -----------------------------------------------------------------------------
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see <https://www.gnu.org/licenses/>.
 *
 * Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
 * -------------------------------------------------------------------------- */

// urdos-build's GUI page: shows the configuration as fields (form.js) or as its TOML text, and asks the server
// (tools/urdos_build/gui.py) to change, check, build and inspect it through the core. The text is the one state: a field
// changes the text, and the text is read again for the fields. The token comes in the address's fragment and goes out in the Authorization header only.
// The outline, the colours and the marks are read from the text line by line: an aid to the eye, never a judgement; what
// the configuration says is decided by the core alone. Text from a file or an answer is set as text, never as HTML.
(function () {
  "use strict";
  var form = window.UrdosForm;
  var THEMES = ["nord-dark", "nord-light", "oneot-dark", "oneot-light"];
  var THEME_KEY = "urdos-build-theme";
  var TOKEN_KEY = "urdos-build-token";
  function stored(store, key) { try { return window[store].getItem(key) || ""; } catch (e) { return ""; } }
  function keep(store, key, value) { try { window[store].setItem(key, value); } catch (e) { /* storage refused */ } }

  var token = "";
  var match = /(?:^|[#&])token=([^&]+)/.exec(window.location.hash);
  if (match) {
    token = decodeURIComponent(match[1]);
    keep("sessionStorage", TOKEN_KEY, token);
    window.history.replaceState(null, "", window.location.pathname);
  } else {
    token = stored("sessionStorage", TOKEN_KEY);
  }
  function dress(theme) {
    if (THEMES.indexOf(theme) >= 0) { document.documentElement.dataset.theme = theme; } else { delete document.documentElement.dataset.theme; }
  }
  dress(stored("localStorage", THEME_KEY));

  function $(id) { return document.getElementById(id); }
  function make(tag, cls, text) {
    var el = document.createElement(tag);
    if (cls) { el.className = cls; }
    if (text !== undefined) { el.textContent = text; }
    return el;
  }
  function call(route, body) {
    var init = { method: body === undefined ? "GET" : "POST", headers: { "Authorization": "Bearer " + token } };
    if (body !== undefined) {
      init.headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(body);
    }
    return fetch(route, init).then(function (r) { return r.json(); });
  }

  // ---- the text: its tables, its keys and where each lies ----
  var saved = "";          // the text as last opened or saved
  var opened = "";         // the file it came from or went to: its folder is where the text's relative paths start
  var tables = [];         // { path, line, keys }
  var places = {};         // a key's or a table's whole path to its line
  var wrong = {};          // the lines a refusal names
  var refused = [];        // what the last check of this text said
  var view = "fields";
  var judged = null;       // the text the result shown is about; null when it is about none
  var past = [];           // the texts before each change by a field, for Undo
  var SCALE = 19;          // the editor's line height, app.css

  function read(text) {
    var seen = {}, at = "", table = null;
    tables = []; places = {};
    text.split("\n").forEach(function (line, n) {
      var m = /^\s*(\[\[?)\s*([A-Za-z0-9_.-]+)\s*\]\]?/.exec(line);
      if (m) {
        at = m[2];
        if (m[1] === "[[") { seen[at] = (seen[at] === undefined ? -1 : seen[at]) + 1; at += "[" + seen[at] + "]"; }
        table = { path: at, line: n, keys: 0 };
        tables.push(table); places[at] = n;
        return;
      }
      m = /^\s*([A-Za-z0-9_-]+)\s*=/.exec(line);
      if (m) {
        places[(at ? at + "." : "") + m[1]] = n;
        if (table) { table.keys += 1; }
      }
    });
  }
  // The line of a refusal's place: the key itself, else the nearest table or key that holds it; -1 for none.
  function lineOf(refusal) {
    var m = /\bline (\d+)/.exec(refusal.where.charAt(0) === "<" ? refusal.what : "");
    if (m) { return Number(m[1]) - 1; }
    var where = refusal.where;
    while (where) {
      if (places[where] !== undefined) { return places[where]; }
      var cut = Math.max(where.lastIndexOf("."), where.lastIndexOf("["));
      if (cut <= 0) { return -1; }
      where = where.slice(0, cut);
    }
    return -1;
  }
  function tableAt(line) {
    var found = null;
    tables.forEach(function (t) { if (t.line <= line) { found = t; } });
    return found;
  }

  // ---- the editor ----
  var WORDS = /("(?:[^"\\]|\\.)*"|'[^']*')|(#.*$)|\b(true|false|\d[\d_.]*)\b/g;
  function paintLine(line) {
    var row = make("span", "line"), from = 0, m;
    if (/^\s*\[\[?[A-Za-z0-9_.\s-]+\]/.test(line)) {
      from = line.indexOf("]") + 1;
      if (line.charAt(from) === "]") { from += 1; }
      row.appendChild(make("span", "t-table", line.slice(0, from)));
    }
    WORDS.lastIndex = from;
    while ((m = WORDS.exec(line)) !== null) {
      if (m.index > from) { row.appendChild(document.createTextNode(line.slice(from, m.index))); }
      row.appendChild(make("span", m[1] ? "t-text" : (m[2] ? "t-note" : "t-value"), m[0]));
      from = m.index + m[0].length;
    }
    if (from < line.length) { row.appendChild(document.createTextNode(line.slice(from))); }
    return row;
  }
  function value(key) {
    var line = places[key] === undefined ? "" : $("text").value.split("\n")[places[key]];
    var m = /=\s*"([^"]*)"/.exec(line);
    return m ? m[1] : "-";
  }
  function paint() {
    var text = $("text").value, lines = text.split("\n");
    var sheet = document.createDocumentFragment(), numbers = document.createDocumentFragment();
    read(text);
    lines.forEach(function (line, n) {
      var row = paintLine(line);
      if (wrong[n]) { row.classList.add("bad"); }
      sheet.appendChild(row);
      numbers.appendChild(make("span", wrong[n] ? "bad" : "", String(n + 1)));
    });
    $("paint").replaceChildren(sheet);
    $("gutter").replaceChildren(numbers);
    $("lines").textContent = lines.length + " lines, " + tables.length + " tables";
    $("target").textContent = value("board.target");
    $("version").textContent = value("os.version");
    $("edited").hidden = text === saved;
    $("stale").hidden = judged === null || judged === text;
    $("undo").disabled = !past.length;
    outline(); scrolled();
  }
  function scrolled() {
    $("paint").scrollTop = $("gutter").scrollTop = $("text").scrollTop;
    $("paint").scrollLeft = $("text").scrollLeft;
  }
  function entry(name, title, bad, missing, act) {
    var el = make("button", "entry");
    el.type = "button"; el.appendChild(make("span", "name", title));
    if (bad) { el.appendChild(make("span", "bad", String(bad))); }
    if (missing) { el.appendChild(make("span", "lacks", String(missing))); }
    if (bad || missing) { el.title = [bad ? bad + " to correct" : "", missing ? missing + " to fill in" : ""].filter(Boolean).join(", "); }
    el.addEventListener("click", act); el.dataset.name = name;
    return el;
  }
  function outline() {
    if (view === "fields") {
      $("outline").replaceChildren.apply($("outline"), form.sections().map(function (s) {
        var own = refused.filter(function (r) { return form.sectionOf(r.where) === s; }), lacks = own.filter(form.missing).length;
        var el = entry(s.id, s.title, own.length - lacks, lacks, function () { form.go(s.id); });
        el.classList.toggle("on", s.id === form.current());
        return el;
      }));
      $("place").textContent = ""; return;
    }
    var list = document.createDocumentFragment();
    tables.forEach(function (t, i) {
      var end = i + 1 < tables.length ? tables[i + 1].line : Infinity, bad = 0;
      Object.keys(wrong).forEach(function (n) { if (n >= t.line && n < end) { bad += wrong[n]; } });
      var el = entry(t.path, t.path, bad, 0, function () { go(t.line, 0); });
      el.classList.toggle("sub", t.path.indexOf(".") > 0);
      el.dataset.line = t.line; el.appendChild(make("span", "count", String(t.keys)));
      list.appendChild(el);
    });
    $("outline").replaceChildren(list);
    where();
  }
  function where() {
    if (view === "fields") { return; }
    var text = $("text"), line = text.value.slice(0, text.selectionStart).split("\n").length - 1, at = tableAt(line);
    $("place").textContent = "line " + (line + 1) + (at ? " in " + at.path : "");
    Array.prototype.forEach.call($("outline").children, function (entry) {
      entry.classList.toggle("on", at !== null && Number(entry.dataset.line) === at.line);
    });
  }
  // The caret to a line, `above` lines of what comes before it in view.
  function go(line, above) {
    var text = $("text"), start = text.value.split("\n").slice(0, line).join("\n").length + (line ? 1 : 0);
    text.focus(); text.setSelectionRange(start, start);
    text.scrollTop = Math.max(0, (line - above) * SCALE); text.scrollLeft = 0;
    scrolled(); where();
  }
  function load(text, path) {
    wrong = {}; refused = []; saved = text; past = []; judged = null;
    $("text").value = text; $("text").scrollTop = 0; $("text").setSelectionRange(0, 0);
    $("crumb").textContent = path; $("stale").hidden = true;
    $("result").replaceChildren(make("p", "empty", "Check holds every setting to its clause and writes nothing. Build makes the card's files in an empty folder."));
    form.forget(); paint(); look();
  }

  // ---- the two views of the one text ----
  var turn = Promise.resolve(), timer = 0, round = 0;
  function notice(words) { $("notice").textContent = words; $("notice").hidden = !words; }
  // One after the other: each change is made in the text the one before it left.
  function inTurn(work) { turn = turn.then(work).catch(function (e) { notice(String(e)); }); return turn; }
  function look() {
    return inTurn(function () {
      var text = $("text").value;
      return call("/api/read", { text: text }).then(function (r) {
        if (text !== $("text").value) { return; }
        $("form").inert = !r.ok; $("form").classList.toggle("stale", !r.ok);
        if (r.ok) { notice(""); form.show(r.values); judgeSoon(); return; }
        notice("The text is not valid TOML" + (/\(at line (\d+)/.test(r.refusals[0].what) ? " at line " + RegExp.$1 : "") + ". Correct it in the Text view to use the fields.");
        refused = r.refusals; marks();
      });
    });
  }
  function change(where, v) {
    inTurn(function () {
      var before = $("text").value, body = { text: before, where: where };
      if (v === undefined) { body.remove = true; } else { body.value = v; }
      return call("/api/edit", body).then(function (r) {
        if (!r.ok) { notice(r.error || "That change could not be made."); return; }
        if (r.text !== before) { past.push(before); }
        $("text").value = r.text; wrong = {}; paint(); form.show(r.values); judgeSoon();
        notice(r.comments_kept ? "" : "The file was written anew to make this change, and its comments are gone. Undo brings them back.");
      });
    });
  }
  function undo() {
    inTurn(function () { if (past.length) { $("text").value = past.pop(); wrong = {}; paint(); } }).then(look);
  }
  // The core's check after each change, without a word in the result: its refusals at the fields and the lines.
  function judgeSoon() { window.clearTimeout(timer); timer = window.setTimeout(judge, 250); }
  function judge() {
    var mine = round += 1, body = config();
    call("/api/check", body).then(function (r) { if (mine === round && body.text === $("text").value) { taken(r); } }).catch(function () { /* shown as offline */ });
  }
  function taken(r) { refused = r.refusals || []; marks(); }
  function marks() {
    wrong = {}; read($("text").value);
    refused.forEach(function (f) { var n = lineOf(f); if (n >= 0) { wrong[n] = (wrong[n] || 0) + 1; } });
    form.judge(refused); paint();
    var lacks = refused.filter(form.missing).length, bad = refused.length - lacks;
    $("ready").textContent = refused.length ? [bad ? bad + " to correct" : "", lacks ? lacks + " to fill in" : ""].filter(Boolean).join(", ") : "ready to build";
    $("ready").className = "tag " + (bad ? "bad" : (lacks ? "edited" : "good"));
  }
  function turnTo(name) {
    form.settle(); view = name;
    $("form").hidden = name !== "fields"; $("code").hidden = name === "fields";
    $("fields").setAttribute("aria-selected", String(name === "fields")); $("source").setAttribute("aria-selected", String(name !== "fields"));
    $("lines").hidden = name === "fields"; $("place").hidden = name === "fields";
    paint();
  }

  // ---- the answers ----
  var count = 0;
  function log(name, words, ok) {
    var text = new Date().toTimeString().slice(0, 8) + "  " + name.toUpperCase() + "  " + words;
    count += 1;
    $("count").textContent = String(count); $("last").textContent = text;
    $("messages").className = ok ? "ok" : "fail";
    $("log").appendChild(make("li", "", text)); $("log").scrollTop = $("log").scrollHeight;
  }
  // Lines "name: what it is" as rows; a line of another form whole.
  function facts(out, title, lines) {
    if (!lines.length) { return; }
    var list = make("dl", "facts");
    lines.forEach(function (line) {
      var m = /^\s*([^:]{1,40}): (.+)$/.exec(line), row = make("div", m ? "" : "whole");
      if (m) { row.appendChild(make("dt", "", m[1])); }
      row.appendChild(make("dd", "", m ? m[2] : line));
      list.appendChild(row);
    });
    out.appendChild(make("h3", "legend", title));
    out.appendChild(list);
  }
  function show(name, r, sent) {
    var out = $("result"), refusals = r.refusals || [], title = name.charAt(0).toUpperCase() + name.slice(1);
    var word = r.ok ? "done" : (r.exit === 1 ? "refused" : "failed");
    out.replaceChildren();
    var head = make("div", "verdict " + (r.ok ? "ok" : "fail"));
    head.appendChild(make("span", "lamp"));
    head.appendChild(make("span", "", title + " " + word + (refusals.length ? ": " + refusals.length + (refusals.length === 1 ? " setting" : " settings") : "")));
    head.appendChild(make("span", "exit", "exit " + r.exit));
    out.appendChild(head);
    if (name === "check" || (name === "build" && refusals.length)) { round += 1; taken(r); }
    refusals.forEach(function (f) {
      var line = lineOf(f), card = make("button", "refusal" + (f.kind === "not built" ? " unbuilt" : ""));
      card.type = "button";
      card.appendChild(make("span", "where", f.where + (line >= 0 ? "  (line " + (line + 1) + ")" : "")));
      card.appendChild(make("span", "", (f.kind === "refused" ? "" : f.kind + ": ") + f.what));
      card.appendChild(make("span", "clause", f.clause));
      card.addEventListener("click", function () {
        if (view === "fields" && form.find(f.where)) { return; }
        if (line >= 0) { turnTo("source"); go(line, 6); }
      });
      out.appendChild(card);
    });
    if (r.error) { out.appendChild(make("p", "remark", r.error)); }
    if (r.isdr_report) { out.appendChild(make("p", "remark", r.isdr_report)); }
    if (name === "check" && r.ok) {
      out.appendChild(make("p", "empty", "Every setting holds for the " + r.target + " target. Nothing was written."));
    }
    if (r.files) { facts(out, r.dry_run ? "Files (dry run)" : "Files written", Object.keys(r.files).map(function (k) { return k + ": " + r.files[k]; })); }
    if (r.board) {
      facts(out, "Board file, in memory", ["size: " + r.board.octets + " octets", "sha256: " + r.board.sha256,
        "written: no, the command line's build writes board.uf2"]);
    }
    facts(out, "Manifest", r.manifest || []);
    facts(out, r.kind ? r.kind.charAt(0).toUpperCase() + r.kind.slice(1) : "Contents", r.lines || []);
    out.scrollTop = 0;
    judged = name === "check" || name === "build" ? sent : null; $("stale").hidden = judged === null || judged === $("text").value;
    log(name, word + (refusals.length ? ", " + refusals.map(function (f) { return f.where; }).join(", ") : "") + (r.error ? ": " + r.error : ""), r.ok);
  }
  function busy(on) {
    ["open", "import", "save", "saveas", "fresh", "example", "check", "build", "inspect"].forEach(function (id) { $(id).disabled = on; });
  }
  function act(name, route, body, after) {
    if ($("check").disabled) { return Promise.resolve(); }
    form.settle(); busy(true);
    // What a field was just given is in the text before the call is made.
    return turn.then(function () { 
      var what = typeof body === "function" ? body() : body;
      return call(route, what).then(function (r) { show(name, r, what && what.text); return r; });
    }).then(function (r) { if (after && r.ok) { after(r); } })
      .catch(function (e) { show(name, { ok: false, exit: 3, error: String(e) }, null); })
      .then(function () { busy(false); });
  }
  function config() { return { text: $("text").value, path: opened || null, isdr_keys_card_pending: $("pending").checked }; }
  function online(ok, words) {
    $("online").textContent = words;
    $("status").className = "pill " + (ok ? "ok" : "fail");
  }

  document.addEventListener("DOMContentLoaded", function () {
    var text = $("text");
    $("theme").value = document.documentElement.dataset.theme || "";
    $("theme").addEventListener("change", function () { dress(this.value); keep("localStorage", THEME_KEY, this.value); });
    var fresh = "", waiting = 0, picker = false, folder = "";
    function name(path) { return path.split("/").pop(); }
    // What is not saved is let go only when the user says so.
    function leave() { form.settle(); return turn.then(function () { return $("text").value === saved || window.confirm("The configuration has changes that are not saved. Leave them?"); }); }
    function choose(kind, relative, take) {
      call("/api/pick", { kind: kind, path: opened || null, relative: relative }).then(function (r) { if (r.ok && r.path) { take(r.path, r.replace); } })
        .catch(function (e) { notice(String(e)); });
    }
    call("/api/health").then(function (r) {
      online(r.ok, r.ok ? "online" : (r.error || "refused"));
      if (!r.ok) { return; }
      picker = r.pick; folder = r.folder; $("open").hidden = picker; $("saveas").hidden = !picker;
      return call("/api/form").then(function (f) {
        fresh = f.new; turnTo("fields");
        form.start($("form"), f.sections, { change: change, drawn: outline, pick: r.pick ? function (take) { choose("open", true, take); } : null });
        Array.prototype.forEach.call(document.querySelectorAll("[data-pick]"), function (b) {
          b.hidden = !r.pick;
          b.addEventListener("click", function () {
            choose(b.dataset.kind || "open", false, function (path) { $(b.dataset.pick).value = path; });
          });
        });
        if (!r.config) { load(fresh, "new card"); return; }
        $("path").value = r.config;
        return call("/api/open", { path: r.config }).then(function (o) { if (o.ok) { opened = o.path; load(o.text, name(o.path)); } else { load(fresh, "new card"); show("open", o); } });
      });
    }).catch(function () { online(false, "no server"); });
    text.addEventListener("input", function () { wrong = {}; paint(); window.clearTimeout(waiting); waiting = window.setTimeout(look, 250); });
    $("fields").addEventListener("click", function () { turnTo("fields"); });
    $("source").addEventListener("click", function () { turnTo("source"); });
    $("undo").addEventListener("click", undo);
    $("pending").addEventListener("change", judgeSoon);
    text.addEventListener("scroll", scrolled);
    ["click", "keyup"].forEach(function (kind) { text.addEventListener(kind, where); });
    function open(path) {
      return leave().then(function (yes) {
        if (!yes) { $("path").value = opened; return; }
        return act("open", "/api/open", { path: path }, function (r) { opened = r.path; $("path").value = r.path; load(r.text, name(r.path)); });
      });
    }
    // To another file than the one open, the text goes with its relative paths named from the new folder (`from`).
    function saveTo(path, replace) {
      var sent = "";
      return act("save", "/api/save", function () {
        var body = { path: path, text: $("text").value };
        sent = body.text;
        if (path !== opened) { body.from = opened; body.replace = Boolean(replace); }
        return body;
      }, function (r) {
        opened = r.path; $("path").value = r.path; $("crumb").textContent = name(r.path);
        if ($("text").value === sent) { $("text").value = r.text; }
        if (r.text !== sent) { past = []; }
        saved = r.text; paint(); look();
        if (!r.comments_kept) { inTurn(function () { notice("The file was written anew for its new folder, without the comments."); }); }
      });
    }
    function saveAs() { choose("save", false, saveTo); }
    function save() {
      var path = $("path").value.trim();
      if (path) { saveTo(path, false); } else if (picker) { saveAs(); } else { notice("Give the file a name first: a path that ends in .toml."); $("path").focus(); }
    }
    function check() { act("check", "/api/check", config); }
    $("open").addEventListener("click", function () { open($("path").value); });
    $("path").addEventListener("keydown", function (e) { if (e.key === "Enter") { e.preventDefault(); open(this.value); } });
    $("import").addEventListener("click", function () { if (picker) { choose("config", false, open); } else { $("upload").click(); } });
    // A browser gives a file's text and not its folder, so the paths in it start from the folder the builder works in.
    $("upload").addEventListener("change", function () {
      var file = this.files[0], input = this;
      if (!file) { return; }
      file.text().then(function (words) {
        input.value = "";
        return leave().then(function (yes) {
          if (!yes) { return; }
          $("path").value = opened = ""; load(words, file.name); saved = ""; paint();
          inTurn(function () { if ($("notice").hidden) { notice("Imported. Relative paths in it are taken from " + folder + "."); } });
        });
      }).catch(function (e) { notice(String(e)); });
    });
    $("save").addEventListener("click", save);
    $("saveas").addEventListener("click", saveAs);
    $("example").addEventListener("click", function () {
      leave().then(function (yes) { if (yes) { act("example", "/api/example", undefined, function (r) { $("path").value = opened = ""; load(r.text, "example"); }); } });
    });
    $("fresh").addEventListener("click", function () { leave().then(function (yes) { if (yes) { $("path").value = opened = ""; load(fresh, "new card"); } }); });
    $("check").addEventListener("click", check);
    $("build").addEventListener("click", function () {
      act("build", "/api/build", function () { var body = config(); body.out = $("out").value; body.dry_run = $("dry").checked; body.keep_config = $("keep").checked; return body; });
    });
    $("inspect").addEventListener("click", function () { act("inspect", "/api/inspect", { path: $("file").value }); });
    $("messages").addEventListener("click", function () {
      var closed = !$("log").hidden;
      $("log").hidden = closed; this.setAttribute("aria-expanded", String(!closed));
    });
    document.addEventListener("keydown", function (e) {
      if (!(e.ctrlKey || e.metaKey)) { return; }
      if (e.key === "s") { e.preventDefault(); save(); }
      if (e.key === "Enter") { e.preventDefault(); check(); }
    });
  });
}());
