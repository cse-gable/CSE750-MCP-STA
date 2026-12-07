"""Build a self-contained HTML page for labeling field-study alerts by hand.

    python make_label_page.py --sample sample.json --out hand_label.html [--seed 750]

The page shows each sampled alert group in a shuffled order, without its stratum,
the detectors that flagged it, or any existing label, so the reviewer judges it
blind. Each item links to the file at the exact commit that was scanned. Answers
are kept in the browser (localStorage) and exported as JSON for agreement.py.

The generated page names the scanned repositories. Keep it out of the repository
until any real bugs in it have been disclosed.
"""
import argparse
import hashlib
import json
import random
from pathlib import Path

LABELS = [
    ('TP', 'Real BOLA',
     'More than one user or tenant; the caller chooses the object; nothing checks that the object '
     'belongs to the caller before it is read or changed.'),
    ('FP-guarded', 'Guarded',
     'A real check binds the object to the caller, in any form: an if/raise, an owner-scoped query or '
     'filter, a helper that returns only the caller\'s object.'),
    ('FP-single-principal', 'Single principal',
     'The server acts for one user or one credential only (stdio or local tool, one API key or token), '
     'so there is no other user to attack.'),
    ('FP-not-object', 'Not an owned object',
     'The selected value is not something a user owns (public or catalogue data, telemetry), or the '
     'code is not a deployed handler (tests, tutorials, dead code).'),
    ('FP-upstream-authz', 'Upstream authorization',
     'The server forwards the request with the caller\'s own credentials to a service that enforces '
     'ownership itself.'),
    ('unsure', 'Unsure', 'You cannot decide from the code. Say why in the note.'),
]

PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Hand labeling: field alerts</title>
<style>
  body { font: 15px/1.45 Georgia, 'Times New Roman', serif; margin: 0; color: #111; }
  header { padding: 10px 20px; border-bottom: 1px solid #ccc; display: flex; gap: 16px; align-items: center; flex-wrap: wrap; }
  header h1 { font-size: 17px; margin: 0 12px 0 0; }
  main { display: grid; grid-template-columns: minmax(0, 1fr) 330px; gap: 20px; padding: 14px 20px; }
  pre { font: 12.5px/1.4 Menlo, Consolas, monospace; background: #f7f7f7; border: 1px solid #ddd;
        padding: 8px 0; overflow: auto; max-height: 72vh; margin: 8px 0 0; }
  pre span { display: block; padding: 0 10px; white-space: pre; }
  pre span.hit { background: #fff1a8; }
  .meta { font-size: 14px; }
  .meta code { font-size: 13px; }
  fieldset { border: 1px solid #ccc; margin: 0 0 12px; padding: 8px 10px; }
  label.opt { display: block; padding: 4px 2px; cursor: pointer; }
  label.opt small { display: block; color: #555; margin-left: 22px; font-size: 12.5px; }
  textarea { width: 100%; box-sizing: border-box; height: 80px; font: 13px Menlo, monospace; }
  button { font: 14px Georgia, serif; padding: 4px 10px; }
  #grid { display: grid; grid-template-columns: repeat(10, 1fr); gap: 3px; margin-top: 10px; }
  #grid button { padding: 3px 0; font-size: 12px; background: #fff; border: 1px solid #bbb; }
  #grid button.done { background: #d9d9d9; }
  #grid button.unsure { background: #f3d39b; }
  #grid button.cur { outline: 2px solid #000; }
  details { margin: 0 20px; padding: 8px 0; border-bottom: 1px solid #eee; }
  details li { margin-bottom: 4px; }
  .muted { color: #666; font-size: 13px; }
  @media (max-width: 900px) { main { grid-template-columns: minmax(0, 1fr); } pre { max-height: 50vh; } }
</style>
</head>
<body>
<header>
  <h1>Hand labeling: field alerts</h1>
  <label>Reviewer <input id="who" size="12" placeholder="your name"></label>
  <span id="progress"></span>
  <button id="export">Export JSON</button>
  <label class="muted">Import <input type="file" id="import" accept=".json"></label>
</header>
<details>
  <summary><b>How to label</b> (keys: 1&ndash;6 pick a label, &larr;/&rarr; or p/n move, Enter next)</summary>
  <p>Read the flagged function. Follow helpers and the server's auth setup through the
  &ldquo;browse repository&rdquo; link when the snippet is not enough. Pick the <b>one</b>
  label that explains the alert; if several fit, prefer the first that applies in this order:
  real bug, guarded, single principal, not an owned object, upstream. Decide on your own
  before discussing any item with anyone else.</p>
  <ol id="rubric"></ol>
</details>
<main>
  <section>
    <div class="meta" id="meta"></div>
    <pre id="code"></pre>
  </section>
  <aside>
    <fieldset><legend>Label</legend><div id="opts"></div></fieldset>
    <label>Note (why; file:line you relied on)<textarea id="note"></textarea></label>
    <p><button id="prev">&larr; Prev</button> <button id="next">Next &rarr;</button></p>
    <div id="grid"></div>
    <p class="muted">Answers are saved in this browser as you go. Export when done and keep the file.</p>
  </aside>
</main>
<script>
const ITEMS = __ITEMS__;
const LABELS = __LABELS__;
const KEY = 'handlabel:' + __SAMPLE_HASH__;
let state = JSON.parse(localStorage.getItem(KEY) || '{"who":"","answers":{},"cur":0}');
const $ = id => document.getElementById(id);
function save() { localStorage.setItem(KEY, JSON.stringify(state)); }
function esc(s) { return s.replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c])); }

$('rubric').innerHTML = LABELS.map(([k, name, d]) => `<li><b>${name}</b> (${k}): ${esc(d)}</li>`).join('');
$('opts').innerHTML = LABELS.map(([k, name, d], i) =>
  `<label class="opt"><input type="radio" name="lab" value="${k}"> ${i + 1}. ${name}<small>${esc(d)}</small></label>`).join('');
$('who').value = state.who;
$('who').oninput = e => { state.who = e.target.value; save(); };

function render() {
  const it = ITEMS[state.cur], a = state.answers[it.id] || {};
  const blob = `https://github.com/${it.repo}/blob/${it.commit}/${it.file}#L${it.line}`;
  const tree = `https://github.com/${it.repo}/tree/${it.commit}`;
  $('meta').innerHTML = `<b>Item ${state.cur + 1} of ${ITEMS.length}</b> &nbsp; <code>${esc(it.repo)}</code><br>` +
    `<code>${esc(it.file)}:${it.line}</code> &nbsp; <a href="${blob}" target="_blank" rel="noopener">open file at scanned commit</a>` +
    ` &middot; <a href="${tree}" target="_blank" rel="noopener">browse repository</a>`;
  $('code').innerHTML = it.context.split('\n').map(l => {
    const m = l.match(/^\s*(\d+)\s/);
    const hit = m && +m[1] === it.line;
    return `<span${hit ? ' class="hit"' : ''}>${esc(l) || ' '}</span>`;
  }).join('');
  const hitEl = $('code').querySelector('.hit');
  if (hitEl) $('code').scrollTop = hitEl.offsetTop - 120;
  document.querySelectorAll('input[name=lab]').forEach(r => r.checked = r.value === a.label);
  $('note').value = a.note || '';
  const done = ITEMS.filter(i => state.answers[i.id] && state.answers[i.id].label).length;
  $('progress').textContent = `${done} / ${ITEMS.length} labeled`;
  $('grid').innerHTML = ITEMS.map((i, k) => {
    const l = (state.answers[i.id] || {}).label;
    const cls = [l ? (l === 'unsure' ? 'unsure' : 'done') : '', k === state.cur ? 'cur' : ''].join(' ');
    return `<button class="${cls}" data-k="${k}">${k + 1}</button>`;
  }).join('');
  save();
}
function setAnswer(patch) {
  const id = ITEMS[state.cur].id;
  state.answers[id] = Object.assign(state.answers[id] || {}, patch, {at: new Date().toISOString()});
  save();
}
function go(d) { state.cur = Math.min(ITEMS.length - 1, Math.max(0, state.cur + d)); render(); }
$('opts').onchange = e => { setAnswer({label: e.target.value}); render(); };
$('note').oninput = e => setAnswer({note: e.target.value});
$('prev').onclick = () => go(-1);
$('next').onclick = () => go(1);
$('grid').onclick = e => { if (e.target.dataset.k) { state.cur = +e.target.dataset.k; render(); } };
document.addEventListener('keydown', e => {
  if (e.target.tagName === 'TEXTAREA' || e.target.tagName === 'INPUT' && e.target.type === 'text') return;
  if (e.key >= '1' && e.key <= String(LABELS.length)) { setAnswer({label: LABELS[+e.key - 1][0]}); render(); }
  else if (e.key === 'ArrowRight' || e.key === 'n' || e.key === 'Enter') go(1);
  else if (e.key === 'ArrowLeft' || e.key === 'p') go(-1);
});
$('export').onclick = () => {
  const out = {reviewer: state.who, exported: new Date().toISOString(), sample: __SAMPLE_HASH__,
    labels: ITEMS.map(i => Object.assign({id: i.id}, state.answers[i.id] || {}))};
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([JSON.stringify(out, null, 1)], {type: 'application/json'}));
  a.download = `hand_labels_${(state.who || 'reviewer').replace(/\W+/g, '_')}.json`;
  a.click();
};
$('import').onchange = async e => {
  const d = JSON.parse(await e.target.files[0].text());
  for (const l of d.labels) if (l.label) state.answers[l.id] = l;
  if (d.reviewer) state.who = $('who').value = d.reviewer;
  render();
};
render();
</script>
</body>
</html>
"""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--sample', type=Path, required=True)
    ap.add_argument('--out', type=Path, required=True)
    ap.add_argument('--seed', type=int, default=750)
    a = ap.parse_args()
    sample = json.loads(a.sample.read_text())
    items = [{k: s[k] for k in ('id', 'repo', 'commit', 'file', 'line', 'context')} for s in sample]
    random.Random(a.seed).shuffle(items)
    sample_hash = json.dumps(hashlib.sha1(','.join(sorted(i['id'] for i in items)).encode()).hexdigest()[:10])
    page = (PAGE.replace('__ITEMS__', json.dumps(items).replace('</', '<\\/'))
                .replace('__LABELS__', json.dumps(LABELS))
                .replace('__SAMPLE_HASH__', sample_hash))
    a.out.write_text(page)
    print(f'{len(items)} items -> {a.out}')


if __name__ == '__main__':
    main()
