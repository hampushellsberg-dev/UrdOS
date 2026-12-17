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
// The fields of urdos-build's page: draws the sections of tools/urdos_build/form.py over what the configuration says, and
// tells app.js of each change as a place ("isd_a.keys[0].key_version") and a value. It judges nothing: what is wrong with a
// value is what the core's check answers, shown at its field. Text is set as text, never as HTML.
window.UrdosForm = (function () {
  "use strict";
  var root, sections = [], values = {}, refusals = [], current = "", hooks = {}, shape = "", later = null, pressed = false, drawing = false;
  var opened = {};   // the items of lists the user opened or closed
  var notes;         // what a drawing is made of: two drawings with the same notes differ in values alone

  function make(tag, cls, text) {
    var el = document.createElement(tag);
    if (cls) { el.className = cls; }
    if (text !== undefined) { el.textContent = text; }
    return el;
  }
  function button(text, cls, act) {
    var el = make("button", cls, text);
    el.type = "button"; el.addEventListener("click", act);
    return el;
  }
  function parts(place) { return place.replace(/\[(\d+)\]/g, ".$1").split("."); }
  function value(place) {
    var at = values;
    parts(place).every(function (p) {
      at = at !== null && typeof at === "object" && Object.prototype.hasOwnProperty.call(at, p) ? at[p] : undefined;
      return at !== undefined;
    });
    return at;
  }
  function blank(v) { return v === undefined || v === ""; }

  // ---- which fields are shown ----
  var byPlace = {};
  function effective(place) { var v = value(place); return v === undefined && byPlace[place] ? byPlace[place].default : v; }
  function shown(f, place) {
    if (value(place) !== undefined) { return true; }
    if (f.unless && value(f.unless) !== undefined) { return false; }
    return !f.when || Object.keys(f.when).every(function (other) { return f.when[other].indexOf(effective(other)) >= 0; });
  }

  // ---- the controls ----
  function commit(place, f, raw) {
    if (drawing) { return; }   // a field taken off the page reports what was typed in it: its item may be gone
    var v = raw.trim();
    if (f.kind === "number" && /^-?\d{1,15}$/.test(v)) { v = Number(v); }
    if (v === "" ? value(place) === undefined : v === value(place)) { return; }
    hooks.change(place, v === "" ? undefined : v);
  }
  function input(place, f, label) {
    var el = make("input"), v = value(place);
    el.type = f.kind === "secret" ? "password" : "text";
    el.spellcheck = false; el.autocomplete = "off";
    if (f.kind === "number") { el.inputMode = "numeric"; el.className = "short"; }
    el.placeholder = f.default !== undefined ? "Default: " + f.default : (f.hint ? "Such as " + f.hint : "");
    if (f.kind === "secret" && f.hint) { el.placeholder = f.hint; }
    el.value = v === undefined ? "" : (typeof v === "object" ? JSON.stringify(v) : String(v));
    el.dataset.control = place; el.setAttribute("aria-label", label);
    el.addEventListener("change", function () { commit(place, f, el.value); });
    el.addEventListener("keydown", function (e) { if (e.key === "Enter") { commit(place, f, el.value); } });
    return el;
  }
  function withTools(place, f, label) {
    var box = make("div", "control"), el = input(place, f, label);
    box.appendChild(el);
    if (f.kind === "secret") {
      var eye = button("Show", "key small", function () {
        el.type = el.type === "password" ? "text" : "password"; eye.textContent = el.type === "password" ? "Show" : "Hide";
      });
      box.appendChild(eye);
    }
    if ((f.kind === "file" || f.kind === "files") && hooks.pick) {
      box.appendChild(button("Browse", "key small", function () { hooks.pick(function (path) { hooks.change(place, path); }); }));
    }
    if (f.wildcard) {
      var any = make("label", "tick"), box2 = make("input");
      box2.type = "checkbox"; box2.checked = value(place) === ""; el.disabled = box2.checked;
      box2.addEventListener("change", function () { hooks.change(place, box2.checked ? "" : undefined); });
      notes.push(box2.checked);
      any.appendChild(box2); any.appendChild(document.createTextNode(f.wildcard)); box.appendChild(any);
    }
    return box;
  }
  function select(place, choices, f, label) {
    var el = make("select"), v = value(place), all = choices.slice(), name = "";
    choices.forEach(function (c) { if (c.value === f.default) { name = c.label; } });
    if (v !== undefined && !choices.some(function (c) { return c.value === v; })) { all.push({ value: v, label: "Not a choice: " + String(v) }); }
    all.unshift({ value: undefined, label: name ? "Default: " + name : "Not set" });
    all.forEach(function (c, i) {
      var option = make("option", "", c.label);
      option.value = String(i); option.selected = c.value === v; el.appendChild(option);
    });
    notes.push(all.length);
    el.dataset.control = place; el.setAttribute("aria-label", label);
    el.addEventListener("change", function () { hooks.change(place, all[Number(el.value)].value); });
    return el;
  }
  function ticks(place, f) {
    var box = make("div", "ticks"), now = Array.isArray(value(place)) ? value(place) : [];
    f.options.forEach(function (o) {
      var label = make("label", "tick"), el = make("input");
      el.type = "checkbox"; el.checked = now.indexOf(o.value) >= 0; el.dataset.control = place + "=" + o.value;
      el.addEventListener("change", function () {
        var had = Array.isArray(value(place)) ? value(place) : [];
        var next = el.checked ? had.concat([o.value]) : had.filter(function (x) { return x !== o.value; });
        hooks.change(place, next.length ? next : undefined);
      });
      label.appendChild(el); label.appendChild(document.createTextNode(o.label)); box.appendChild(label);
    });
    return box;
  }
  function several(place, f) {   // a list of files or texts: one line each and an empty one to add the next
    var box = make("div", "several"), now = Array.isArray(value(place)) ? value(place) : [];
    now.concat([undefined]).forEach(function (v, i) {
      var line = withTools(place + "[" + i + "]", f, f.label + " " + (i + 1));
      if (v !== undefined) { line.appendChild(button("Remove", "key small", function () { hooks.change(place + "[" + i + "]", undefined); })); }
      box.appendChild(line);
    });
    notes.push(now.length);
    return box;
  }

  // ---- lists of tables and groups ----
  function fields(list, base, out) {
    list.forEach(function (f) {
      var place = base + f.key;
      if (shown(f, place)) { out.appendChild(f.kind === "list" ? table(f, place) : (f.kind === "group" ? group(f, place) : row(f, place))); }
    });
  }
  function row(f, place) {
    var el = make("div", "field"), words = make("div", "words"), control;
    el.dataset.place = place; notes.push(place);
    words.appendChild(make("span", "label", f.label));
    if (f.help) { words.appendChild(make("span", "help", f.help)); }
    if (f.kind === "choice") { control = select(place, f.options, f, f.label); }
    else if (f.kind === "flag") { control = select(place, [{ value: true, label: "Yes" }, { value: false, label: "No" }], f, f.label); }
    else if (f.kind === "set") { control = ticks(place, f); }
    else if (f.kind === "files" || f.kind === "texts") { control = several(place, f); }
    else { control = withTools(place, f, f.label); }
    var side = make("div", "side-control");
    side.appendChild(control); side.appendChild(make("p", "wrong"));
    el.title = place; el.appendChild(words); el.appendChild(side);
    return el;
  }
  function group(f, place) {
    var el = make("fieldset", "group-box"), on = value(place) !== undefined, head = make("label", "switch"), tick = make("input");
    el.dataset.place = place; notes.push(place, on);
    tick.type = "checkbox"; tick.checked = on; tick.dataset.control = place;
    tick.addEventListener("change", function () { hooks.change(place, tick.checked ? {} : undefined); });
    head.appendChild(tick); head.appendChild(make("span", "label", f.label));
    if (f.help) { head.appendChild(make("span", "help", f.help)); }
    el.appendChild(head); el.appendChild(make("p", "wrong"));
    if (on) { fields(f.fields, place + ".", el); }
    return el;
  }
  function titleOf(f, place, i) {
    var words = f.title.map(function (k) { var v = value(place + "." + k); return Array.isArray(v) ? v.join(", ") : v; })
      .filter(function (v) { return !blank(v); });
    return f.item + " " + (words.length ? words.join(" / ") : i + 1);
  }
  function octet(n) { return (n < 16 ? "0" : "") + n.toString(16).toUpperCase(); }
  // How far a set's version goes up to be one the list does not have yet; 0 when all are taken.
  function step(p, items) {
    var first = parseInt(p.items[0][p.free.key], 16), had = items.map(function (x) { return String(x[p.free.key]).toUpperCase(); });
    for (var n = first; n <= p.free.last; n += 1) { if (had.indexOf(octet(n)) < 0) { return n - first; } }
    return 0;
  }
  function table(f, place) {
    var el = make("div", "list" + (f.plain ? " plain" : "")), now = value(place), items = Array.isArray(now) ? now : [];
    el.dataset.place = place; notes.push(place, items.length, now === undefined);
    var head = make("div", "list-head");
    head.appendChild(make("span", "label", f.label));
    if (f.help) { head.appendChild(make("span", "help", f.help)); }
    el.appendChild(head);
    el.appendChild(make("p", "wrong"));
    if (Array.isArray(now) && !now.length && f.empty_note) { el.appendChild(make("p", "empty", f.empty_note)); }
    items.forEach(function (_, i) {
      var at = place + "[" + i + "]", inside;
      if (f.plain && items.length === 1) { fields(f.fields, at + ".", el); return; }
      inside = make("details", "item"); inside.dataset.place = at;
      inside.open = opened[at] === undefined ? items.length < 3 : opened[at];
      inside.addEventListener("toggle", function () { opened[at] = inside.open; });
      var top = make("summary"), name = make("span", "label", titleOf(f, at, i));
      name.dataset.title = at; top.appendChild(name); top.appendChild(make("span", "bad-count"));
      top.appendChild(button("Remove", "key small", function (e) {
        e.preventDefault();
        Object.keys(opened).forEach(function (k) { if (k.indexOf(place + "[") === 0) { delete opened[k]; } });
        hooks.change(at, undefined);
      }));
      inside.appendChild(top); inside.appendChild(make("p", "wrong"));
      fields(f.fields, at + ".", inside); el.appendChild(inside);
    });
    var tools = make("div", "tools");
    f.presets.forEach(function (p) {
      tools.appendChild(button(p.label, "key small", function () {
        var up = p.free ? step(p, items) : 0;
        p.items.forEach(function (item, j) {
          var at = place + "[" + (items.length + j) + "]", next = JSON.parse(JSON.stringify(item));
          if (up) { next[p.free.key] = octet(parseInt(item[p.free.key], 16) + up); }
          opened[at] = true; hooks.change(at, next);
        });
      }));
    });
    if (f.empty && now === undefined) { tools.appendChild(button(f.empty, "key small", function () { hooks.change(place, []); })); }
    if (f.empty && Array.isArray(now) && !now.length) { tools.appendChild(button("Use the default", "key small", function () { hooks.change(place, undefined); })); }
    el.appendChild(tools);
    return el;
  }

  // ---- what the check said, at the fields ----
  function near(where) {   // the shown place a refusal belongs to: its own, else the nearest that holds it
    var found = {};
    Array.prototype.forEach.call(root.querySelectorAll("[data-place]"), function (el) { found[el.dataset.place] = el; });
    for (var at = where; at; at = at.slice(0, Math.max(at.lastIndexOf("."), at.lastIndexOf("["), 0))) { if (found[at]) { return found[at]; } }
    return null;
  }
  function holds(f, base, where) {
    var place = base + f.key;
    return where === place || where.indexOf(place + ".") === 0 || where.indexOf(place + "[") === 0;
  }
  function sectionOf(where) {
    var found = sections.filter(function (s) { return s.fields.some(function (f) { return holds(f, "", where); }); })[0];
    for (var at = where; at && !found; at = at.slice(0, Math.max(at.lastIndexOf("."), 0))) {
      found = sections.filter(function (s) { return s.fields.some(function (f) { return f.key.indexOf(at + ".") === 0; }); })[0];
    }
    return found || null;
  }
  function missing(r) {
    var v = value(r.where);
    return blank(v) || (typeof v === "object" && !Array.isArray(v) && !Object.keys(v).length);
  }
  function mark() {
    Array.prototype.forEach.call(root.querySelectorAll(".wrong"), function (el) { el.textContent = ""; });
    Array.prototype.forEach.call(root.querySelectorAll(".bad-count"), function (el) { el.textContent = ""; el.classList.remove("bad"); });
    Array.prototype.forEach.call(root.querySelectorAll(".is-wrong, .is-missing"), function (el) { el.classList.remove("is-wrong", "is-missing"); });
    refusals.forEach(function (r) {
      var home = sectionOf(r.where);
      if (!home || home.id !== current) { return; }
      var el = near(r.where), lacks = missing(r);
      // A table with nothing in it: its first field stands for it.
      if (!el && lacks) { el = root.querySelector('[data-place^="' + r.where + '."]'); }
      else if (lacks) { lacks = el !== null && el.dataset.place === r.where && !el.classList.contains("list"); }
      el = el || root; lacks = lacks && el !== root;
      var note = el.querySelector(".wrong");
      el.classList.add(lacks && !el.classList.contains("is-wrong") ? "is-missing" : "is-wrong");
      if (!lacks) { el.classList.remove("is-missing"); }
      var words = lacks ? "Required" : (r.kind === "not built" ? "Not possible on this card yet: " : "") +
        (el.dataset.place === r.where ? "" : r.where + " ") + r.what;
      note.textContent = (note.textContent ? note.textContent + "; " : "") + words; note.title = r.clause;
      for (var up = el.closest("details"); up; up = up.parentElement.closest("details")) {
        var c = up.querySelector(".bad-count"); c.textContent = String(Number(c.textContent || 0) + 1);
        if (!lacks) { c.classList.add("bad"); }
      }
    });
  }

  // ---- drawing ----
  function build() {
    var s = sections.filter(function (x) { return x.id === current; })[0], page = make("div", "page");
    notes = [current];
    page.appendChild(make("h2", "", s.title)); page.appendChild(make("p", "note", s.note)); page.appendChild(make("p", "wrong"));
    fields(s.fields, "", page);
    var i = sections.indexOf(s), foot = make("div", "steps");
    if (i > 0) { foot.appendChild(button("Back: " + sections[i - 1].title, "key", function () { go(sections[i - 1].id); })); }
    if (i + 1 < sections.length) { foot.appendChild(button("Next: " + sections[i + 1].title, "key lit", function () { go(sections[i + 1].id); })); }
    page.appendChild(foot);
    return page;
  }
  function controls(from) {
    var out = {};
    Array.prototype.forEach.call(from.querySelectorAll("[data-control]"), function (el) { out[el.dataset.control] = el; });
    return out;
  }
  function draw() {
    if (!sections.length) { return; }
    if (pressed) { later = draw; return; }   // a click under way would lose its button
    var page = build(), now = JSON.stringify(notes), old = controls(root), fresh = controls(page), active = document.activeElement;
    if (now === shape) {
      Object.keys(fresh).forEach(function (k) {
        if (old[k] && old[k] !== active) { old[k].value = fresh[k].value; old[k].checked = fresh[k].checked; }
      });
      Array.prototype.forEach.call(page.querySelectorAll("[data-title]"), function (el) {
        Array.prototype.forEach.call(root.querySelectorAll("[data-title]"), function (o) { if (o.dataset.title === el.dataset.title) { o.textContent = el.textContent; } });
      });
    } else {
      var at = active && root.contains(active) ? active.dataset.control : "", typed = at ? active.value : "", from = at ? active.selectionStart : null;
      var top = root.scrollTop;
      drawing = true; root.replaceChildren(page); drawing = false; shape = now; root.scrollTop = top;
      if (at && fresh[at]) {
        fresh[at].focus();
        if (fresh[at].type === "text" || fresh[at].type === "password") {
          fresh[at].value = typed;
          if (from !== null) { fresh[at].setSelectionRange(from, from); }
        }
      }
    }
    mark(); hooks.drawn();
  }
  function go(id) {
    if (id !== current) { current = id; shape = ""; draw(); root.scrollTop = 0; }
  }
  document.addEventListener("pointerdown", function () { pressed = true; }, true);
  ["pointerup", "pointercancel"].forEach(function (kind) {
    document.addEventListener(kind, function () {
      window.setTimeout(function () { var run = later; pressed = false; later = null; if (run) { run(); } }, 0);
    }, true);
  });

  return {
    start: function (element, list, calls) {
      root = element; sections = list; hooks = calls; current = list[0].id;
      (function walk(fs, base) { fs.forEach(function (f) { byPlace[base + f.key] = f; if (f.kind === "group") { walk(f.fields, base + f.key + "."); } }); }(
        [].concat.apply([], list.map(function (s) { return s.fields; })), ""));
    },
    show: function (v) { values = v; draw(); },
    judge: function (list) { refusals = list; if (sections.length) { mark(); } },
    forget: function () { opened = {}; shape = ""; },
    sections: function () { return sections; },
    current: function () { return current; },
    go: go,
    missing: missing,
    sectionOf: sectionOf,
    // The field a refusal names, opened and brought into view; false when no field is for it.
    find: function (where) {
      var s = sectionOf(where);
      if (!s) { return false; }
      go(s.id);
      var el = near(where);
      if (!el) { return false; }
      for (var up = el.closest("details"); up; up = up.parentElement.closest("details")) { up.open = true; }
      el.scrollIntoView({ block: "center" });
      var control = el.querySelector("[data-control]");
      if (control) { control.focus({ preventScroll: true }); }
      return true;
    },
    // What is typed in a field and not yet taken over.
    settle: function () {
      var el = document.activeElement;
      if (el && root && root.contains(el) && el.dataset.control && el.tagName === "INPUT" && el.type !== "checkbox") { el.dispatchEvent(new Event("change")); }
    }
  };
}());
