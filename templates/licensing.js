// Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
// The licensing advisor, in the page: the same combinations as Get-PostureLicenseAdvice, so ticking a goal or naming
// another product recomputes the recommendation without saving anything. The page holds no price and chooses on
// function alone: first, for a tenant on a suite without Teams, a combination that does not move it to one with Teams,
// then a combination that brings no product nobody asked for (a suite is made of products, madeOf,
// and one the tenant neither holds nor needs for a chosen goal counts against it), then the fewest licences, then
// keeping the suite the tenant holds, then the least overlap with other products, then the order of the data. A Pester test runs this file under node on the same inputs as the PowerShell
// (without a price file) and compares the answers; change one, change both.
var tkLicenseAdvice = (function () {
  'use strict';
  function advise(data, state) {
    var feat = {}; data.features.forEach(function (f) { feat[f.id] = f; });
    var order = data.features.map(function (f) { return f.id; });
    var owned = {}; data.owned.forEach(function (id) { owned[id] = true; });
    var vendorOf = {};
    data.features.forEach(function (f) { var v = f.coveredBy && state.thirdParty[f.coveredBy]; if (v && v !== 'none') { vendorOf[f.id] = v; } });
    var have = {}; Object.keys(owned).forEach(function (k) { have[k] = true; }); Object.keys(vendorOf).forEach(function (k) { have[k] = true; });
    var isSecurity = function (id) { return !feat[id] || feat[id].kind !== 'value'; };
    var unmet = function (g, set) { return g.needs.filter(function (grp) { return !grp.some(function (x) { return set[x]; }); }); };
    var chosen = data.goals.filter(function (g) { return state.goals.length ? state.goals.indexOf(g.id) >= 0 : g.core; });
    var groups = []; chosen.forEach(function (g) { unmet(g, have).forEach(function (grp) { groups.push(grp); }); });
    // Every chosen goal's groups, met or not, and those of every goal the tenant meets today: a suite replaces the
    // current one, so it must cover the chosen goals itself and must not take away a goal that is met now.
    var chosenIds = {}; chosen.forEach(function (g) { chosenIds[g.id] = true; });
    var allGroups = []; chosen.forEach(function (g) { g.needs.forEach(function (grp) { allGroups.push(grp); }); });
    data.goals.forEach(function (g) { if (!chosenIds[g.id] && unmet(g, have).length === 0) { g.needs.forEach(function (grp) { allGroups.push(grp); }); } });
    var fits = function (b) { return !(b.seatCap && state.seats > b.seatCap); };
    // Is a licence sold on what is held? Any one of its bases will do; a base that is itself a list needs every SKU
    // in it (Office 365 E3 with Enterprise Mobility + Security E3). No requiresBase: no base.
    var onBase = function (b, skus) {
      if (!(b.requiresBase && b.requiresBase.length)) { return true; }
      return b.requiresBase.some(function (base) { return [].concat(base).every(function (s) { return skus.indexOf(s) >= 0; }); });
    };
    var betterCover = function (a, b) {
      if (b === null) { return true; }
      if (a.idx.length !== b.idx.length) { return a.idx.length < b.idx.length; }
      if (a.brings !== b.brings) { return a.brings < b.brings; }
      if (a.uncapped !== b.uncapped) { return a.uncapped < b.uncapped; }
      for (var i = 0; i < a.idx.length; i++) { if (a.idx[i] !== b.idx[i]) { return a.idx[i] < b.idx[i]; } }
      return false;
    };
    // The add-ons that close every gap in need on top of base: every way of covering the first open group is tried
    // in turn, so the answer is the best one and not the first found.
    var cover = function (base, need, skusHeld, noRedundant) {
      var baseSet = {}; base.forEach(function (x) { baseSet[x] = true; });
      var open = need.filter(function (grp) { return !grp.some(function (x) { return baseSet[x]; }); });
      if (!open.length) { return { items: [] }; }
      var cands = [];
      data.bundles.forEach(function (b) {
        if (b.kind !== 'addon' || !fits(b)) { return; }
        if (!onBase(b, skusHeld)) { return; }
        if (noRedundant && b.features.some(function (x) { return vendorOf[x] && !owned[x]; })) { return; }
        var hits = open.map(function (grp) { return grp.some(function (x) { return b.features.indexOf(x) >= 0; }); });
        if (hits.some(function (h) { return h; })) { cands.push({ bundle: b, hits: hits }); }
      });
      var best = null, seen = {}, stack = [{ idx: [], covered: open.map(function () { return false; }) }];
      while (stack.length) {
        var n = stack.pop();
        if (best && n.idx.length > best.idx.length) { continue; }
        var g = n.covered.indexOf(false);
        if (g < 0) {
          var brought = {}; n.idx.forEach(function (i) { cands[i].bundle.features.forEach(function (x) { brought[x] = true; }); });
          n.brings = Object.keys(brought).length;
          n.uncapped = n.idx.filter(function (i) { return !cands[i].bundle.seatCap; }).length;
          if (betterCover(n, best)) { best = n; }
          continue;
        }
        for (var c = cands.length - 1; c >= 0; c--) {
          if (!cands[c].hits[g] || n.idx.indexOf(c) >= 0) { continue; }
          var idx = n.idx.concat([c]).sort(function (x, y) { return x - y; });
          var key = idx.join(',');
          if (seen[key]) { continue; }
          seen[key] = true;
          var hitsC = cands[c].hits;
          stack.push({ idx: idx, covered: n.covered.map(function (v, i) { return v || hitsC[i]; }) });
        }
      }
      if (best === null) { return null; }
      return { items: best.idx.map(function (i) { return cands[i].bundle; }) };
    };
    // The same, with what the add-ons themselves need (ID Governance needs Entra ID P1, the Intune Suite needs Intune).
    var coverAll = function (base, need, skusHeld, noRedundant) {
      var needList = need.slice(), found = null;
      for (var round = 0; round < 4; round++) {
        found = cover(base, needList, skusHeld, noRedundant);
        if (found === null) { return null; }
        var set = {}; base.forEach(function (x) { set[x] = true; });
        found.items.forEach(function (b) { b.features.forEach(function (x) { set[x] = true; }); });
        var lacking = {};
        found.items.forEach(function (b) { b.features.forEach(function (x) { ((feat[x] && feat[x].requires) || []).forEach(function (r) { if (r && !set[r]) { lacking[r] = true; } }); }); });
        var list = Object.keys(lacking).sort();
        if (!list.length) { return found; }
        list.forEach(function (r) { needList.push([r]); });
      }
      return found;
    };
    var names = function (list) { var n = list.map(function (b) { return b.name; }); return n.length <= 1 ? n.join('') : n.slice(0, n.length - 1).join(', ') + ' and ' + n[n.length - 1]; };
    var overlapCount = function (list) { var s = {}; list.forEach(function (b) { b.features.forEach(function (x) { if (vendorOf[x] && !owned[x]) { s[x] = true; } }); }); return Object.keys(s).length; };
    var heldSkus = data.ownedSkus || [];
    var heldBundles = data.bundles.filter(function (b) { return heldSkus.indexOf(b.sku) >= 0; });
    var heldSuites = heldBundles.filter(function (b) { return b.kind === 'suite' && !b.companion; });
    var heldCompanions = heldBundles.filter(function (b) { return b.kind === 'suite' && b.companion; });
    // An add-on that brings no feature compared here is neither kept nor replaced by a move, as in Get-PostureLicenseAdvice.
    var heldAddons = heldBundles.filter(function (b) { return b.kind === 'addon' && b.features.length > 0; });
    var mainSuite = null; heldSuites.forEach(function (b) { if (mainSuite === null || b.features.length > mainSuite.features.length) { mainSuite = b; } });
    // A suite with requiresBase (the suites without Teams) is a move only for a tenant on one of its bases.
    var candidateSuites = data.bundles.filter(function (s) { return s.kind === 'suite' && !s.companion && fits(s) && onBase(s, heldSkus) && heldSkus.indexOf(s.sku) < 0 && s.features.some(function (x) { return !owned[x] && isSecurity(x); }); });

    // The products a move to a suite would bring that the tenant does not hold and no open gap of a chosen goal needs.
    // A suite inside a suite is opened up, not counted.
    var askedFor = {}; groups.forEach(function (grp) { grp.forEach(function (x) { askedFor[x] = true; }); });
    var bundleBySku = {}; data.bundles.forEach(function (b) { bundleBySku[b.sku] = b; });
    var unaskedOf = function (suite) {
      var count = 0, todo = [suite], seenPart = {};
      while (todo.length) {
        var s = todo.pop();
        (s.madeOf || []).forEach(function (id) {
          var part = bundleBySku[id];
          if (!part || heldSkus.indexOf(id) >= 0 || seenPart[id]) { return; }
          seenPart[id] = true;
          if (part.kind === 'suite') { todo.push(part); return; }
          var fresh = part.features.filter(function (x) { return !have[x] && isSecurity(x); });
          if (fresh.length && !fresh.some(function (x) { return askedFor[x]; })) { count++; }
        });
      }
      return count;
    };

    // The suite held was bought without Teams (the suites with requiresBase are those), and a move to one with Teams
    // brings back what the tenant chose to leave out: it is told of one only after everything else that covers the goals.
    var hasBase = function (s) { return !!(s && s.requiresBase && s.requiresBase.length); };
    var bringsTeams = function (suite) { return hasBase(mainSuite) && suite && !hasBase(suite) ? 1 : 0; };

    // Step one: every combination that works. Step two: the one to recommend.
    var made = [];
    var addPlan = function (kind, suite, items, replaced, kept) {
      var all = (suite ? [suite] : []).concat(items);
      made.push({ kind: kind, teams: bringsTeams(suite), suite: suite, items: items, replaced: replaced, kept: kept, unasked: kind === 'suite' && suite ? unaskedOf(suite) : 0, count: all.length, kindOrder: kind === 'suite' ? 1 : 0, overlap: overlapCount(all), order: made.length });
    };
    var skuKey = function (c) { return (c ? c.items : []).map(function (b) { return b.sku; }).join(','); };
    if (groups.length) {
      var addOnly = coverAll(Object.keys(have), groups, heldSkus, false);
      if (addOnly && addOnly.items.length) { addPlan('addons', null, addOnly.items, [], []); }
      if (Object.keys(vendorOf).length) {
        var lean = coverAll(Object.keys(have), groups, heldSkus, true);
        if (lean && lean.items.length && skuKey(lean) !== skuKey(addOnly)) { addPlan('addons', null, lean.items, [], []); }
      }
      candidateSuites.forEach(function (s) {
        var suiteSet = {}; s.features.forEach(function (x) { suiteSet[x] = true; });
        var kept = heldAddons.filter(function (b) { return onBase(b, [s.sku]) && b.features.some(function (x) { return !suiteSet[x]; }); });
        var keptCompanions = heldCompanions.filter(function (b) { return b.features.some(function (x) { return !suiteSet[x]; }); });
        var replaced = (mainSuite ? [mainSuite] : []).concat(heldCompanions.filter(function (b) { return keptCompanions.indexOf(b) < 0; }), heldAddons.filter(function (b) { return kept.indexOf(b) < 0; }));
        var base = s.features.concat(Object.keys(vendorOf));
        kept.forEach(function (b) { base = base.concat(b.features); });
        keptCompanions.forEach(function (b) { base = base.concat(b.features); });
        var extra = coverAll(base, allGroups, [s.sku].concat(kept.map(function (b) { return b.sku; })), false);
        if (extra === null) { return; }
        addPlan('suite', s, extra.items, replaced, kept.concat(keptCompanions));
      });
    }
    var top = null;
    made.forEach(function (m) {
      var better = top === null ? true
        : m.teams !== top.teams ? m.teams < top.teams
        : m.unasked !== top.unasked ? m.unasked < top.unasked
        : m.count !== top.count ? m.count < top.count
          : m.kindOrder !== top.kindOrder ? m.kindOrder < top.kindOrder
            : m.overlap !== top.overlap ? m.overlap < top.overlap
              : false;
      if (better) { top = m; }
    });

    // A combination in terms of function only: each licence with the goals it is there for and what it brings.
    var describe = function (plan) {
      var prerequisite = [];
      var all = (plan.suite ? [plan.suite] : []).concat(plan.items);
      var brought = {}; all.forEach(function (b) { b.features.forEach(function (x) { brought[x] = true; }); });
      var licences = all.map(function (b) {
        var mine = {}; b.features.forEach(function (x) { mine[x] = true; });
        return {
          sku: b.sku, name: b.name, role: (plan.suite && b === plan.suite) ? 'moveTo' : 'add',
          covers: chosen.filter(function (g) { return unmet(g, have).some(function (grp) { return grp.some(function (x) { return mine[x]; }); }); }).map(function (g) { return g.name; }),
          brings: order.filter(function (id) { return mine[id] && !owned[id] && !vendorOf[id] && isSecurity(id); }).map(function (id) { return feat[id].name; }),
          neededBy: data.features.filter(function (f) { return f.requires && f.requires.length && brought[f.id] && !mine[f.id] && f.requires.some(function (r) { return mine[r] && !have[r]; }); }).map(function (f) { return f.name; })
        };
      });
      var after = {}; Object.keys(brought).forEach(function (x) { after[x] = true; });
      plan.kept.forEach(function (b) { b.features.forEach(function (x) { after[x] = true; }); });
      heldBundles.forEach(function (b) { if (plan.replaced.indexOf(b) < 0) { b.features.forEach(function (x) { after[x] = true; }); } });
      var card = {
        kind: plan.kind,
        title: plan.kind === 'suite' ? 'Move to ' + plan.suite.name + (plan.items.length ? ' with ' + names(plan.items) : '') : 'Add ' + names(plan.items) + (mainSuite ? ' to ' + mainSuite.name : ' to what you have'),
        licences: licences,
        replaces: plan.replaced.map(function (b) { return { name: b.name, by: plan.suite.name }; }),
        keeps: plan.kept.map(function (b) { return b.name; }),
        noLonger: order.filter(function (id) { return !after[id] && plan.replaced.some(function (b) { return b.features.indexOf(id) >= 0; }); }).map(function (id) { return feat[id].name; }),
        redundant: order.filter(function (id) { return brought[id] && !owned[id] && vendorOf[id]; }).map(function (id) { return { name: feat[id].name, vendor: vendorOf[id] }; }),
        alsoIncludes: order.filter(function (id) { return brought[id] && !owned[id] && !isSecurity(id); }).map(function (id) { return feat[id].name; })
      };
      var seenNote = {};
      Object.keys(brought).forEach(function (x) {
        ((feat[x] && feat[x].requires) || []).forEach(function (r) { if (!have[r] && !brought[r]) { var note = feat[x].name + ' needs ' + feat[r].name + '.'; if (!seenNote[note]) { seenNote[note] = true; prerequisite.push(note); } } });
      });
      return { card: card, prerequisite: prerequisite };
    };
    var recommended = null, prerequisite = [], alternatives = [];
    if (top) {
      var told = describe(top);
      recommended = told.card; prerequisite = told.prerequisite;
      // Up to two other combinations that cover the same goals, in the order the rules give. Left out: far more
      // licences than the recommended one, the same licences reached another way, a move to a suite that closes none
      // of the gaps itself, and a move that would take away something the tenant has today.
      var keyOf = function (m) { return (m.suite ? [m.suite] : []).concat(m.items).map(function (b) { return b.sku; }).sort().join('+'); };
      var closesAGap = function (suite) { return groups.some(function (grp) { return grp.some(function (x) { return suite.features.indexOf(x) >= 0; }); }); };
      var seenPlan = {}; seenPlan[keyOf(top)] = true;
      made.filter(function (m) { return m !== top && m.count <= top.count + 3 && (m.kind !== 'suite' || closesAGap(m.suite)); })
        .sort(function (x, y) { return (x.teams - y.teams) || (x.unasked - y.unasked) || (x.count - y.count) || (x.kindOrder - y.kindOrder) || (x.overlap - y.overlap) || (x.order - y.order); })
        .forEach(function (m) {
          var k = keyOf(m);
          if (seenPlan[k]) { return; }
          seenPlan[k] = true;
          var other = describe(m).card;
          if (!other.noLonger.length && alternatives.length < 2) { alternatives.push(other); }
        });
    }
    // Licences the tenant holds today that overlap: everything one brings is also in another it holds.
    var heldOverlap = [];
    heldBundles.forEach(function (small) {
      if (!small.features.length) { return; }
      var found = false;
      heldBundles.forEach(function (big) {
        if (found || big.kind !== 'suite' || big === small || big.features.length <= small.features.length) { return; }
        if (small.features.every(function (x) { return big.features.indexOf(x) >= 0; })) { heldOverlap.push({ licence: small.name, includedIn: big.name }); found = true; }
      });
    });
    // Each gap once, in the order met: two goals that lack the same feature are one thing to buy.
    var missingSeen = {}, missingOnce = [];
    groups.forEach(function (grp) { var k = grp.join('|'); if (!missingSeen[k]) { missingSeen[k] = true; missingOnce.push(grp.map(function (x) { return feat[x].name; })); } });
    return {
      goals: chosen.map(function (g) { return g.id; }),
      met: groups.length === 0,
      missing: missingOnce,
      recommended: recommended,
      alternatives: alternatives,
      heldOverlap: heldOverlap,
      prerequisite: prerequisite
    };
  }
  return advise;
}());
if (typeof module === 'object' && module.exports) { module.exports = tkLicenseAdvice; }
