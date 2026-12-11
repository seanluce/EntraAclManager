'use strict';

// ---------- helpers ----------
const $ = (id) => document.getElementById(id);
function el(tag, props = {}, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === 'class') e.className = v;
    else if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else if (v === true) e.setAttribute(k, '');
    else if (v !== false && v != null) e.setAttribute(k, v);
  }
  for (const kid of kids.flat()) if (kid != null) e.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
  return e;
}

const nodes = (list) => list.flat(Infinity).filter((x) => x != null && x !== false);

async function api(path, { method = 'GET', body } = {}) {
  const init = { method, headers: {} };
  if (body !== undefined) {
    init.headers['Content-Type'] = 'application/json';
    init.headers['X-Requested-With'] = 'EntraAclManager';
    init.body = JSON.stringify(body);
  }
  const r = await fetch(path, init);
  let data = null;
  try { data = await r.json(); } catch { /* empty body */ }
  if (!r.ok) {
    const err = new Error(data?.error || (r.status === 401 ? 'Session expired. Use the launch link in the console.' : `Request failed (${r.status}).`));
    err.status = r.status;
    throw err;
  }
  return data;
}

const APPLIES = [
  ['ThisFolderSubfoldersAndFiles', 'This folder, subfolders and files'],
  ['ThisFolderAndSubfolders', 'This folder and subfolders'],
  ['ThisFolderAndFiles', 'This folder and files'],
  ['ThisFolderOnly', 'This folder only'],
  ['SubfoldersAndFilesOnly', 'Subfolders and files only'],
  ['SubfoldersOnly', 'Subfolders only'],
  ['FilesOnly', 'Files only'],
];
const APPLIES_TEXT = Object.fromEntries(APPLIES.map(([k, v]) => [k, v]));
APPLIES_TEXT.ThisObjectOnly = 'This file';
const appliesText = (a) => APPLIES_TEXT[a] || a;

const state = { info: {}, acl: null, names: {}, selected: null, selectedNode: null, rootNode: null };

let bannerKey = '';
// key: what the message is about (a folder path). The banner clears itself when that same thing works again,
// and the × button dismisses it by hand.
function banner(msg, info = false, key = '') {
  const b = $('banner');
  bannerKey = msg ? key : '';
  b.hidden = !msg;
  b.className = 'banner' + (info ? ' info' : '');
  b.replaceChildren(...(msg ? [el('span', {}, msg), el('button', { type: 'button', class: 'bclose', title: 'Dismiss', 'aria-label': 'Dismiss', onclick: () => banner('') }, '×')] : []));
}
const clearBanner = (key) => { if (key && bannerKey === key) banner(''); };

// ---------- tree ----------
function makeNode(name, path) {
  const kids = el('div', { class: 'kids' });
  kids.hidden = true;
  const tw = el('span', { class: 'tw' }, '▸');
  const label = el('span', { class: 'name', title: path }, name);
  const row = el('div', { class: 'row' }, tw, label);
  const node = el('div', { class: 'node', 'data-path': path }, row, kids);
  let loaded = false;

  async function toggle(force) {
    const open = force ?? kids.hidden;
    if (open && !loaded) {
      tw.textContent = '…';
      try {
        const children = await api('/api/children?path=' + encodeURIComponent(path));
        for (const c of children.filter((c) => c.isDirectory)) kids.append(makeNode(c.name, c.path));
        loaded = true;
        clearBanner('list:' + path);
      } catch (e) { banner(e.message, false, 'list:' + path); tw.textContent = '▸'; return; }
    }
    kids.hidden = !open;
    tw.textContent = open ? '▾' : '▸';
  }
  // Re-list this folder (and, when deep, every expanded folder below it). Existing nodes keep their open/closed state;
  // new folders appear, folders that no longer exist disappear.
  async function refresh(deep) {
    if (!loaded) return;
    const shown = tw.textContent;
    tw.textContent = '…';
    try {
      const children = (await api('/api/children?path=' + encodeURIComponent(path))).filter((c) => c.isDirectory);
      const old = new Map([...kids.children].map((n) => [n.dataset.path, n]));
      const next = children.map((c) => old.get(c.path) ?? makeNode(c.name, c.path));
      kids.replaceChildren(...next);
      clearBanner('list:' + path);
      if (deep) await Promise.all(next.filter((n) => n.isLoaded()).map((n) => n.refresh(true)));
    } catch (e) { banner(e.message, false, 'list:' + path); }
    tw.textContent = kids.hidden ? '▸' : '▾';
    if (shown === '…') tw.textContent = '…';
  }
  node.refresh = refresh;
  node.isLoaded = () => loaded;
  tw.addEventListener('click', (ev) => { ev.stopPropagation(); toggle(); });
  row.addEventListener('click', () => {
    document.querySelectorAll('#tree .row.sel').forEach((r) => r.classList.remove('sel'));
    row.classList.add('sel');
    state.selectedNode = node;
    toggle(true);
    selectPath(path);
  });
  node.expand = () => toggle(true);
  return node;
}

async function browse(path) {
  banner('');
  const tree = $('tree');
  tree.replaceChildren();
  const root = makeNode(path, path);
  state.rootNode = state.selectedNode = root;
  tree.append(root);
  $('treeRefreshSel').disabled = $('treeRefreshAll').disabled = false;
  await root.expand();
  root.querySelector('.row').classList.add('sel');
  selectPath(path);
}

async function refreshTree(all) {
  const node = all ? state.rootNode : state.selectedNode;
  if (!node) return;
  const btns = [$('treeRefreshSel'), $('treeRefreshAll')];
  btns.forEach((b) => { b.disabled = true; });
  try {
    banner('');
    if (!node.isLoaded()) await node.expand(); else await node.refresh(all);
  } finally { btns.forEach((b) => { b.disabled = false; }); }
}
$('treeRefreshSel').addEventListener('click', () => refreshTree(false));
$('treeRefreshAll').addEventListener('click', () => refreshTree(true));

// ---------- ACL panel ----------
async function selectPath(path) {
  state.selected = path;
  const panel = $('panel');
  panel.replaceChildren(el('p', { class: 'muted' }, 'Loading…'));
  try {
    state.acl = await api('/api/acl?path=' + encodeURIComponent(path));
    clearBanner('acl:' + path);
  } catch (e) { panel.replaceChildren(el('p', { class: 'err' }, e.message)); return; }
  state.names = {};
  renderAcl();
  loadNames();
}

async function loadNames() {
  const sids = [...new Set(state.acl.aces.map((a) => a.sid).filter(Boolean))];
  if (!sids.length) return;
  try {
    const r = await api('/api/names', { method: 'POST', body: { sids } });
    state.names = r.names || {};
    renderAcl();
    if (r.error) banner('Some names could not be resolved: ' + r.error, true, 'names');
    else clearBanner('names');
  } catch (e) { banner('Name lookup unavailable: ' + e.message, true, 'names'); }
}

const mark = (ace, on) =>
  on ? el('span', { class: ace.type === 'Deny' ? 'deny' : 'allow' }, (ace.type === 'Deny' ? '✕ ' : '✓ ') + (ace.type || '')) : el('span', { class: 'muted' }, 'Not set');

// ---------- PowerShell display: syntax highlighting + copy ----------
// A small tokenizer is enough for the scripts this app generates. It builds DOM nodes (never innerHTML) and the
// concatenated text always equals the input, so what is shown is exactly what is copied.
const PS_KEYWORDS = new Set(['if', 'else', 'elseif', 'function', 'throw', 'try', 'catch', 'finally', 'foreach', 'for', 'while', 'return', 'param', 'in', 'switch', 'do', 'until', 'break', 'continue']);
const PS_OPERATORS = new Set(['eq', 'ne', 'gt', 'ge', 'lt', 'le', 'like', 'notlike', 'match', 'notmatch', 'contains', 'notcontains', 'in', 'notin', 'and', 'or', 'not', 'xor', 'is', 'isnot', 'as', 'join', 'split', 'replace', 'f']);
const PS_TOKENS = [
  ['comment', /#[^\n]*/y],
  ['string', /'(?:[^']|'')*'/y],
  ['string', /"(?:[^"`]|`[\s\S])*"/y],
  ['type', /\[[A-Za-z_][\w.]*(?:\[\])?\]/y],
  ['variable', /\$\{[^}]*\}|\$(?:\w+:)?\w+/y],
  ['operator', /-[A-Za-z]+\b/y],      // refined below: comparison operators vs. parameters
  ['number', /\b\d+(?:\.\d+)?\b/y],
  ['word', /[A-Za-z_]\w*(?:-[A-Za-z_]\w*)*/y],
  ['punct', /::|[(){}\[\];,.|=+*\/!<>]/y],
  ['space', /\s+/y],
];

function highlightPowerShell(code) {
  const frag = document.createDocumentFragment();
  const push = (cls, text) => frag.append(cls ? el('span', { class: 'ps-' + cls }, text) : document.createTextNode(text));
  let i = 0, prev = '';
  while (i < code.length) {
    let hit = null;
    for (const [kind, re] of PS_TOKENS) {
      re.lastIndex = i;
      const m = re.exec(code);
      if (m && m.index === i && m[0].length) { hit = [kind, m[0]]; break; }
    }
    if (!hit) { push('', code[i]); i += 1; continue; }
    let [kind, text] = hit;
    if (kind === 'operator') { const o = text.slice(1).toLowerCase(); kind = PS_OPERATORS.has(o) || PS_OPERATORS.has(o.replace(/^[ci](?=\w)/, '')) ? 'operator' : 'param'; }
    else if (kind === 'word') {
      if (prev === '.' || prev === '::') kind = 'member';
      else if (/^[A-Z][A-Za-z]*-[A-Z]\w*$/.test(text)) kind = 'cmdlet';
      else if (PS_KEYWORDS.has(text.toLowerCase())) kind = 'keyword';
      else kind = '';
    }
    else if (kind === 'punct' || kind === 'space') kind = '';
    push(kind, text);
    if (hit[0] !== 'space') prev = text;
    i += text.length;
  }
  return frag;
}

const COPY_ICON = '<rect x="5.5" y="5.5" width="8" height="8.5" rx="1.2" fill="none" stroke="currentColor" stroke-width="1.3"/><path d="M10.5 3.5v-.3A1.2 1.2 0 0 0 9.3 2H3.7A1.2 1.2 0 0 0 2.5 3.2v6.6A1.2 1.2 0 0 0 3.7 11h.3" fill="none" stroke="currentColor" stroke-width="1.3"/>';
const CHECK_ICON = '<path d="M3 8.5l3.2 3.2L13 4.8" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/>';
function svgIcon(inner) {
  const svg = new DOMParser().parseFromString(
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" width="16" height="16" aria-hidden="true">${inner}</svg>`, 'image/svg+xml').documentElement;
  return document.importNode(svg, true);
}

// A collapsed PowerShell block: the same operation done by hand. Code does not wrap (it scrolls sideways);
// the icon button copies the exact script.
function scriptBlock(summary, script, note) {
  if (!script) return null;
  const code = el('code', {}, highlightPowerShell(script));
  const pre = el('pre', { class: 'script', tabindex: '0' }, code);
  const copy = el('button', { type: 'button', class: 'copybtn', title: 'Copy to clipboard', 'aria-label': 'Copy script to clipboard' }, svgIcon(COPY_ICON));
  copy.addEventListener('click', async () => {
    let ok = true;
    try { await navigator.clipboard.writeText(script); }
    catch { ok = false; const r = document.createRange(); r.selectNodeContents(code); getSelection().removeAllRanges(); getSelection().addRange(r); }
    copy.replaceChildren(svgIcon(ok ? CHECK_ICON : COPY_ICON));
    copy.title = ok ? 'Copied' : 'Selected: press Ctrl+C';
    copy.classList.toggle('done', ok);
    setTimeout(() => { copy.replaceChildren(svgIcon(COPY_ICON)); copy.title = 'Copy to clipboard'; copy.classList.remove('done'); }, 2000);
  });
  return el('details', { class: 'manual' }, el('summary', {}, summary),
    note ? el('p', { class: 'muted' }, note) : null,
    el('div', { class: 'codewrap' }, pre, copy));
}

function renderAcl() {
  const acl = state.acl;
  const panel = $('panel');
  const canEdit = !state.info.demo;
  const rows = acl.aces.map((a) => {
    const name = a.sid && state.names[a.sid];
    const who = el('td', {},
      name || a.sid || '(unsupported entry: ' + a.rawType + ')',
      a.isSpecial ? el('span', { class: 'chip sp', title: 'Rights: ' + a.rightsText + ' (' + a.mask + ')' }, 'Special') : null,
      a.type === 'Deny' ? el('span', { class: 'chip deny' }, 'Deny') : null,
      name ? el('div', { class: 'sid' }, a.sid) : null);
    const editable = a.sid && a.type && !a.isInherited;
    return el('tr', {},
      who,
      el('td', { class: 'cell' }, mark(a, a.basic.fullControl)),
      el('td', { class: 'cell' }, mark(a, a.basic.modify)),
      el('td', { class: 'cell' }, mark(a, a.basic.readAndExecute)),
      el('td', { class: 'cell' }, mark(a, a.basic.read)),
      el('td', { class: 'cell' }, mark(a, a.basic.write)),
      el('td', {}, a.isInherited ? 'Yes' : '–'),
      el('td', {}, appliesText(a.appliesTo)),
      el('td', { class: 'act' },
        el('button', { class: 'link', title: a.isInherited ? 'Inherited: change it on the parent' : 'Edit', disabled: !editable || !canEdit, onclick: () => openEdit(a) }, 'Edit'),
        el('button', { class: 'link danger', title: 'Remove this entry', disabled: !editable || !canEdit, onclick: () => removeRow(a) }, 'Remove')));
  });

  panel.replaceChildren(...nodes([
    el('h2', {}, 'Manage access'),
    el('div', { class: 'sub' }, acl.isContainer ? 'Folder' : 'File'),
    el('dl', { class: 'meta' },
      el('dt', {}, 'Name'), el('dd', {}, acl.name),
      el('dt', {}, 'Path'), el('dd', {}, acl.path),
      el('dt', {}, 'Owner'), el('dd', {}, acl.owner || '–'),
      el('dt', {}, 'Inheritance'), el('dd', {}, acl.isProtected ? 'Disabled (explicit entries only from this level)' : 'Enabled')),
    el('div', { class: 'toolbar' },
      el('button', { disabled: !canEdit || !state.info.graph, title: state.info.graph ? '' : 'Name lookup not configured (set Graph:ClientId). Use Add Security ID.', onclick: openPicker }, '＋ Add Entra user/group'),
      el('button', { disabled: !canEdit, onclick: () => openEdit(null, '') }, '＋ Add Security ID'),
      el('button', { disabled: !canEdit, onclick: openInheritance }, 'Manage inheritance'),
      el('button', { onclick: () => selectPath(acl.path) }, '↻ Reload')),
    scriptBlock('Run it manually: read these permissions (PowerShell)', acl.readScript,
      'The app reads the DACL with these .NET calls, as the signed-in Windows user.'),
    el('table', {},
      el('thead', {}, el('tr', {}, ['User/group', 'Full control', 'Modify', 'Read & execute', 'Read', 'Write', 'Inherited', 'Applies to', ''].map((h) => el('th', {}, h)))),
      el('tbody', {}, rows)),
    rows.length ? null : el('p', { class: 'muted' }, 'No entries.'),
  ]));
}

// ---------- dialogs ----------
function showDialog(dlg, ...content) {
  dlg.replaceChildren(...nodes(content));
  if (!dlg.open) dlg.showModal();
}

function openPicker() {
  const input = el('input', { type: 'text', placeholder: 'Search groups and users by name or UPN', 'aria-label': 'Search' });
  const list = el('ul', { class: 'pick' });
  const err = el('div', { class: 'err' });
  const spin = el('span', { class: 'spinner', hidden: true, 'aria-hidden': 'true' });
  const msg = el('span', {}, 'Type at least 2 characters to search Microsoft Entra ID.');
  const status = el('div', { class: 'pickstatus muted', 'aria-live': 'polite' }, spin, msg);
  let timer, seq = 0;
  const show = (text, busy = false) => { msg.textContent = text; spin.hidden = !busy; };
  input.addEventListener('input', () => {
    clearTimeout(timer);
    const q = input.value.trim();
    const mine = ++seq;                     // a slower, older response must never overwrite a newer one
    err.textContent = '';
    if (q.length < 2) { list.replaceChildren(); show('Type at least 2 characters to search Microsoft Entra ID.'); return; }
    show('Searching Microsoft Entra ID…', true);
    timer = setTimeout(async () => {
      try {
        const items = await api('/api/directory/search?q=' + encodeURIComponent(q));
        if (mine !== seq) return;
        list.replaceChildren(...items.map((i) => el('li', { onclick: () => { $('pickDlg').close(); openEdit(null, i.sid, i.displayName); } },
          `${i.kind}: ${i.displayName}`, i.userPrincipalName ? ` <${i.userPrincipalName}>` : '', el('div', { class: 'sid' }, i.sid))));
        show(items.length ? `${items.length} result${items.length === 1 ? '' : 's'} for “${q}”. Select one to continue.` : `No users or groups found for “${q}”.`);
      } catch (e) {
        if (mine !== seq) return;
        list.replaceChildren(); show(''); err.textContent = e.message;
      }
    }, 350);
  });
  showDialog($('pickDlg'), el('h3', {}, 'Add Entra user/group'), input, status, list, err,
    el('div', { class: 'btns' }, el('button', { onclick: () => $('pickDlg').close() }, 'Cancel')));
  input.focus();
}

const RIGHTS = [['FullControl', 'Full control'], ['Modify', 'Modify'], ['ReadAndExecute', 'Read & execute'], ['Read', 'Read'], ['Write', 'Write']];
const IMPLIES = { FullControl: ['Modify', 'ReadAndExecute', 'Read', 'Write'], Modify: ['ReadAndExecute', 'Read', 'Write'], ReadAndExecute: ['Read'] };

// ace: existing row to edit, or null to add. sid/label prefill the principal when adding.
function openEdit(ace, sid = '', label = '') {
  const adding = !ace;
  const acl = state.acl;
  // Editing an entry, or adding from the picker: the principal is fixed, so show it as text instead of an input.
  const fixedPrincipal = !adding || !!sid;
  const shownName = adding ? label : (state.names[ace.sid] || '');
  const sidInput = el('input', { type: 'text', value: adding ? sid : ace.sid, spellcheck: 'false', 'aria-label': 'Security ID',     placeholder: 'S-1-… or a Windows name such as CREATOR OWNER' });
  const BUILTINS = [['CREATOR OWNER', 'S-1-3-0'], ['SYSTEM', 'S-1-5-18'], ['Administrators', 'S-1-5-32-544'], ['Users', 'S-1-5-32-545'], ['Authenticated Users', 'S-1-5-11'], ['Everyone', 'S-1-1-0']];
  const builtinSel = adding && !sid
    ? el('select', { 'aria-label': 'Common built-in accounts' }, el('option', { value: '' }, 'Common built-in accounts…'),
        BUILTINS.map(([n, v]) => el('option', { value: v }, `${n} (${v})`)))
    : null;
  const typeSel = el('select', {}, el('option', { value: 'Allow' }, 'Allow'), el('option', { value: 'Deny' }, 'Deny'));
  typeSel.value = ace?.type || 'Allow';
  const checks = {};
  const boxes = RIGHTS.map(([k, text]) => {
    const cb = el('input', { type: 'checkbox', checked: !!ace?.basic?.[k[0].toLowerCase() + k.slice(1)], disabled: !!ace?.isSpecial });
    cb.addEventListener('change', () => {
      if (cb.checked) for (const i of IMPLIES[k] || []) checks[i].checked = true;
      else for (const [p, implied] of Object.entries(IMPLIES)) if (implied.includes(k)) checks[p].checked = false;
    });
    checks[k] = cb;
    return el('label', {}, cb, ' ' + text);
  });
  const custom = el('input', { type: 'text', value: ace?.isSpecial ? ace.mask : '', placeholder: 'Advanced: hex mask such as 0x1301BF (overrides the boxes)', spellcheck: 'false' });
  const known = ace && APPLIES.some(([k]) => k === ace.appliesTo);
  const appliesSel = el('select', { disabled: !acl.isContainer },
    ace && !known ? el('option', { value: '' }, 'Keep current (' + ace.appliesTo + ')') : null,
    APPLIES.map(([k, t]) => el('option', { value: k }, t)));
  appliesSel.value = ace ? (known ? ace.appliesTo : '') : 'ThisFolderSubfoldersAndFiles';
  const err = el('div', { class: 'err' });
  builtinSel?.addEventListener('change', () => {
    if (!builtinSel.value) return;
    sidInput.value = builtinSel.value;
    // CREATOR OWNER only makes sense on child objects, so default its scope accordingly.
    if (builtinSel.value === 'S-1-3-0' && acl.isContainer) appliesSel.value = 'SubfoldersAndFilesOnly';
  });

  function request() {
    const rights = RIGHTS.map(([k]) => k).filter((k) => checks[k].checked);
    const useCustom = custom.value.trim().length > 0;
    if (!useCustom && !rights.length) throw new Error('Select at least one permission.');
    const body = {
      path: acl.path, expectedSddl: acl.sddl, kind: adding ? 'add' : 'edit', sid: sidInput.value.trim(),
      type: typeSel.value, rights: useCustom ? null : rights, customMask: useCustom ? custom.value.trim() : null,
      appliesTo: acl.isContainer && appliesSel.value ? appliesSel.value : null, oldAce: ace?.aceSddl ?? null,
    };
    // Keep the existing inheritance scope when the user did not touch it.
    if (!adding && appliesSel.value === ace.appliesTo) body.appliesTo = null;
    return body;
  }

  showDialog($('editDlg'),
    el('h3', {}, adding ? 'Add permissions' : 'Edit permissions'),
    fixedPrincipal
      ? el('div', { class: 'principal' }, el('div', { class: 'muted' }, 'Principal'),
          el('div', {}, shownName || sidInput.value), shownName ? el('div', { class: 'muted mono' }, sidInput.value) : null)
      : el('label', {}, 'Security ID or Windows account name', sidInput),
    builtinSel,
    el('label', {}, 'Type', typeSel),
    el('fieldset', {}, el('legend', {}, 'Permissions'), boxes, ace?.isSpecial ? el('div', { class: 'muted' }, 'This entry has special rights: ' + ace.rightsText) : null, custom),
    el('label', {}, 'Applies to', appliesSel),
    err,
    el('div', { class: 'btns' },
      el('button', { onclick: () => $('editDlg').close() }, 'Cancel'),
      el('button', { class: 'primary', onclick: async () => { try { await preview(request(), $('editDlg')); } catch (e) { err.textContent = e.message; } } }, 'Review changes')));
}

function openInheritance() {
  const acl = state.acl;
  const choice = el('select', {},
    acl.isProtected ? el('option', { value: 'enable' }, 'Enable inheritance from the parent folder') : null,
    acl.isProtected ? null : el('option', { value: 'keep' }, 'Disable inheritance and convert inherited entries to explicit entries'),
    acl.isProtected ? null : el('option', { value: 'drop' }, 'Disable inheritance and remove all inherited entries'));
  const err = el('div', { class: 'err' });
  showDialog($('editDlg'),
    el('h3', {}, 'Manage inheritance'),
    el('p', {}, 'Currently: ' + (acl.isProtected ? 'inheritance is disabled.' : 'inheritance is enabled.')),
    choice, err,
    el('div', { class: 'btns' },
      el('button', { onclick: () => $('editDlg').close() }, 'Cancel'),
      el('button', { class: 'primary', onclick: async () => {
        try {
          await preview({ path: acl.path, expectedSddl: acl.sddl, kind: 'inheritance', protect: choice.value !== 'enable', keepInherited: choice.value !== 'drop' }, $('editDlg'));
        } catch (e) { err.textContent = e.message; }
      } }, 'Review changes')));
}

async function removeRow(a) {
  try {
    await preview({ path: state.acl.path, expectedSddl: state.acl.sddl, kind: 'remove', oldAce: a.aceSddl }, null);
  } catch (e) { banner(e.message); }
}

// Dry run first; the user confirms the diff (and any warnings) before anything is written.
async function preview(body, closeFirst) {
  const res = await api('/api/change', { method: 'POST', body: { ...body, dryRun: true } });
  if (!res.changed) throw new Error(res.reason || 'Nothing to change.');
  closeFirst?.close();
  const ack = el('input', { type: 'checkbox' });
  const err = el('div', { class: 'err' });
  const applyBtn = el('button', { class: 'primary', disabled: res.warnings.length > 0, onclick: async () => {
    applyBtn.disabled = true;
    try {
      const out = await api('/api/change', { method: 'POST', body: { ...body, dryRun: false, acknowledgeWarnings: ack.checked } });
      if (!out.applied) throw new Error(out.reason || 'The change was not applied.');
      $('previewDlg').close();
      state.acl = out.acl;
      state.names = {};
      renderAcl(); loadNames();
      if (state.info.auditRemote) setTimeout(refreshAuditBadge, 4000);
      banner(out.warnings.length ? out.warnings.join(' ') : '', true);
    } catch (e) { err.textContent = e.message; applyBtn.disabled = false; }
  } }, 'Apply');
  ack.addEventListener('change', () => { applyBtn.disabled = !ack.checked; });

  showDialog($('previewDlg'),
    el('h3', {}, 'Review changes'),
    el('p', { class: 'muted' }, state.acl.path),
    res.removed.map((t) => el('div', { class: 'diff rem' }, '− ' + t)),
    res.added.map((t) => el('div', { class: 'diff add' }, '+ ' + t)),
    !res.added.length && !res.removed.length ? el('p', {}, 'Inheritance settings change; inherited entries are recalculated by Windows after the write.') : null,
    res.warnings.map((w) => el('div', { class: 'warn' }, '⚠ ' + w)),
    scriptBlock('Run it manually: PowerShell equivalent of this change', res.script,
      'Applying here and running this script do the same thing: check the DACL is unchanged, save a backup, write the new DACL, print the result. Do one or the other, not both.'),
    res.warnings.length ? el('label', {}, ack, ' I understand and want to apply this change') : null,
    el('p', { class: 'muted' }, 'The current permissions are saved to a local backup before they are changed.'),
    err,
    el('div', { class: 'btns' }, el('button', { onclick: () => $('previewDlg').close() }, 'Cancel'), applyBtn));
}

// ---------- Azure volume list ----------
async function loadVolumes() {
  const sel = $('volSelect');
  try {
    const r = await api('/api/volumes');
    sel.replaceChildren(el('option', { value: '' }, `Volumes from Azure… (${r.volumes.length}${r.filter === 'all' ? '' : ' Entra'})`),
      ...r.volumes.map((v) => el('option', { value: v.unc, title: `${v.name} | ${v.resourceGroup} | ${v.location} | ${v.basis}` }, v.unc + (v.entraKerberos === false ? '  (not Entra)' : ''))));
    sel.title = r.note;
    sel.hidden = false;
    if (!r.volumes.length) banner(r.note + ' No volumes matched.', true);
  } catch (e) { banner('Could not list Azure volumes: ' + e.message, true); }
}
$('volSelect').addEventListener('change', (e) => {
  if (!e.target.value) return;
  $('pathInput').value = e.target.value;
  browse(e.target.value).catch((err) => banner(err.message));
});

// ---------- optional local logo ----------
// Shows wwwroot/logo.svg or wwwroot/logo.png if you place one next to the app. No logo ships with the project.
(function logo() {
  const img = $('logo'); const tries = ['logo.svg', 'logo.png']; let i = 0;
  img.addEventListener('load', () => { img.hidden = false; });
  img.addEventListener('error', () => { if (++i < tries.length) img.src = tries[i]; });
  img.src = tries[0];
})();

// ---------- start ----------
$('goForm').addEventListener('submit', (e) => {
  e.preventDefault();
  const p = $('pathInput').value.trim();
  if (p) browse(p).catch((err) => banner(err.message));
});

// Off-box audit (Azure Monitor Logs): only shown when something is wrong, so a silent upload failure can't go unnoticed.
async function refreshAuditBadge() {
  try {
    const i = await api('/api/info');
    const b = $('auditBadge');
    if (i.auditRemote && (i.auditError || i.auditPending > 0)) {
      b.textContent = 'Audit upload pending (' + i.auditPending + ')'; b.title = i.auditError || 'Uploading…'; b.hidden = false;
    } else b.hidden = true;
  } catch { /* ignore */ }
}

// ---------- audit log viewer ----------
async function openAudit() {
  const dlg = $('auditDlg');
  showDialog(dlg, el('h3', {}, 'Audit log'), el('p', { class: 'muted' }, 'Loading…'));
  let data;
  try { data = await api('/api/audit?limit=500'); }
  catch (e) { showDialog(dlg, el('h3', {}, 'Audit log'), el('p', { class: 'err' }, e.message), el('div', { class: 'btns' }, el('button', { onclick: () => dlg.close() }, 'Close'))); return; }

  const filter = el('input', { type: 'text', placeholder: 'Filter by user, path, SID or action', 'aria-label': 'Filter', spellcheck: 'false' });
  const body = el('tbody');
  const count = el('span', { class: 'muted' });
  const entryLines = (r) => r.added.length || r.removed.length
    ? [...r.removed.map((t) => el('div', { class: 'diff rem' }, '− ' + t)), ...r.added.map((t) => el('div', { class: 'diff add' }, '+ ' + t))]
    : [el('span', { class: 'muted' }, `+${r.addedCount} / −${r.removedCount} entries`)];
  function draw() {
    const q = filter.value.trim().toLowerCase();
    const rows = data.records.filter((r) => !q || [r.user, r.path, r.sid, r.kind].some((v) => (v || '').toLowerCase().includes(q)));
    count.textContent = `${rows.length} of ${data.records.length} shown (newest first)`;
    body.replaceChildren(...rows.map((r) => el('tr', {},
      el('td', { class: 'nowrap' }, r.utc && !r.utc.startsWith('0001') ? new Date(r.utc).toLocaleString() : '–'),
      el('td', {}, r.user || '–'),
      el('td', {}, r.kind || '–'),
      el('td', { class: 'wrap' }, r.path || '–', r.sid ? el('div', { class: 'sid' }, r.sid) : null),
      el('td', {}, entryLines(r)))));
    if (!rows.length) body.replaceChildren(el('tr', {}, el('td', { colspan: 5, class: 'muted' }, data.records.length ? 'No matching entries.' : 'No changes have been recorded yet.')));
  }
  filter.addEventListener('input', draw);
  draw();

  const remote = !data.remote ? 'Azure Monitor Logs: not configured (this list is the local file only).'
    : data.error ? 'Azure Monitor Logs: upload problem. ' + data.error + ` (${data.pending} waiting)`
    : data.pending > 0 ? `Azure Monitor Logs: ${data.pending} record(s) waiting to upload.` : 'Azure Monitor Logs: up to date.';
  showDialog(dlg,
    el('h3', {}, 'Audit log'),
    el('div', { class: data.remote && data.error ? 'warn' : 'muted' }, remote),
    el('div', { class: 'auditbar' }, filter, count),
    el('div', { class: 'auditwrap' }, el('table', {},
      el('thead', {}, el('tr', {}, ['When', 'User', 'Action', 'Path', 'Changes'].map((h) => el('th', {}, h)))), body)),
    el('div', { class: 'btns' }, el('button', { onclick: () => dlg.close() }, 'Close')));
}
$('auditBtn').addEventListener('click', () => openAudit().catch((e) => banner(e.message)));

// Shown on every launch. Nothing else is usable until it is accepted; the acceptance is written to the audit log.
function showNotice() {
  return new Promise((resolve) => {
    const dlg = $('noticeDlg');
    dlg.addEventListener('cancel', (e) => e.preventDefault());   // Esc must not skip it
    const ack = el('input', { type: 'checkbox' });
    const go = el('button', { class: 'primary', disabled: true, onclick: async () => {
      go.disabled = true;
      try { await api('/api/notice', { method: 'POST', body: {} }); } catch { /* the notice still counts; the log write is best effort */ }
      dlg.close(); resolve();
    } }, 'Continue');
    ack.addEventListener('change', () => { go.disabled = !ack.checked; });
    showDialog(dlg,
      el('h3', {}, 'Before you continue'),
      el('p', {}, 'This is an independent community tool. It is not a Microsoft or NetApp product and is not supported by either.'),
      el('p', {}, 'It changes file and folder permissions as the Windows user who is signed in. A wrong change can lock people out of data or expose it to the wrong people.'),
      el('p', {}, 'It has not been verified against every Azure NetApp Files configuration. Try changes on a scratch folder first.'),
      el('p', {}, 'Before each change, the app shows you exactly what will change and saves the current permissions to a backup on this computer. Backups and an audit log are kept in ',
        el('code', {}, '%LOCALAPPDATA%\\EntraAclManager'), '.'),
      el('p', {}, el('strong', {}, 'You are responsible for the changes you apply.')),
      el('label', { class: 'ackrow' }, ack, ' I understand and want to continue'),
      el('div', { class: 'btns' }, go));
  });
}

(async function init() {
  try {
    state.info = await api('/api/info');
    await showNotice();
    const badge = $('modeBadge');
    if (state.info.graphMode === 'azcli') {
      const lb = $('lookupBadge');
      lb.textContent = 'Name lookups: Azure CLI (checking…)'; lb.hidden = false;
      api('/api/directory/account').then((r) => { lb.textContent = r.account ? 'Name lookups as ' + r.account + ' (Azure CLI)' : 'Name lookups: Azure CLI'; })
        .catch((e) => {
          lb.textContent = state.info.fallback ? 'Name lookups: browser sign-in on first use' : 'Name lookups unavailable (run az login)';
          lb.title = e.message;
        });
    } else if (state.info.graphMode === 'app') {
      const lb = $('lookupBadge'); lb.textContent = 'Name lookups: app sign-in'; lb.hidden = false;
    }
    if (state.info.auditRemote) { refreshAuditBadge(); setInterval(refreshAuditBadge, 60000); }
    if (state.info.graph || state.info.demo) loadVolumes();
    if (state.info.demo) { badge.textContent = 'Demo (read-only sample data)'; badge.hidden = false; $('pathInput').value = '\\\\demo-server.example.com\\share'; }
  } catch (e) { banner(e.message); }
})();
