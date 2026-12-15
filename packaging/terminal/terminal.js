'use strict';
(() => {
  const element = id => document.getElementById(id);
  const tabs = new Map();
  const appearance = matchMedia('(prefers-color-scheme: dark)');
  const picker = element('picker');
  const tabMenu = element('tabMenu');
  const tabStrip = element('tabStrip');
  const tabList = element('tabs');
  const scrollLeft = element('scrollLeft');
  const scrollRight = element('scrollRight');
  const pasteDialog = element('pasteDialog');
  const renameDialog = element('renameDialog');
  const renameInput = element('renameInput');
  const search = element('search');
  const encoder = new TextEncoder();
  const actions = ['duplicate', 'connect', 'disconnect', 'reconnect'];
  const maxTabs = 8;
  const defaultFontSize = 13;
  // The isolated terminal never needs access to the authenticated panel.
  const platform = window.HopHarborTerminalPlatform ||
    (/^Win/.test(navigator.platform) ? 'win32' : 'darwin');
  const useCommand = platform === 'darwin';
  if (!useCommand) {
    element('newTab').title = 'New terminal (Ctrl+Shift+T)';
    element('dimensions').title = 'Text size: Ctrl+Shift+Plus / Minus · Reset: Ctrl+Shift+0';
    tabMenu.classList.add('ctrl-shortcuts');
    for (const key of tabMenu.querySelectorAll('kbd')) {
      key.textContent = key.textContent.replace('⌘', 'Ctrl+Shift+');
    }
  }
  let fontSize = defaultFontSize;
  let pendingPaste = null;
  let forcedTheme = null;
  let active = null;
  let expanded = false;
  let sessions = [];
  let noticeTimer;
  let tabNumber = 0;

  function post(message) {
    window.webkit.messageHandlers.terminal.postMessage(message);
  }

  function theme() {
    const style = getComputedStyle(document.documentElement);
    const color = name => style.getPropertyValue('--' + name).trim();
    const palette = document.documentElement.dataset.theme === 'dark' ? {
      black: '#37373c', red: '#f18e85', green: '#91ceaa', yellow: '#e5c480',
      blue: '#83afe9', magenta: '#cb9de1', cyan: '#7ed0c4', white: '#dbdbe0',
      brightBlack: '#92929e'
    } : {
      black: '#19191c', red: '#aa372d', green: '#236b43', yellow: '#855c10',
      blue: '#185baa', magenta: '#874793', cyan: '#086e70', white: '#626974',
      brightBlack: '#646474', brightRed: '#be3e37', brightGreen: '#257446',
      brightYellow: '#906611', brightBlue: '#2364b8', brightMagenta: '#934c9f',
      brightCyan: '#097778', brightWhite: '#555961'
    };
    return { ...palette, background: color('surface'), foreground: color('text'),
      cursor: color('cursor'), cursorAccent: color('surface'), selectionBackground: color('selection') };
  }

  function decorate(node, session) {
    node.querySelector('span').textContent = session.name;
    if (/^#[0-9a-f]{6}$/i.test(session.color)) node.style.setProperty('--session', session.color);
    else node.style.removeProperty('--session');
  }

  function tabState(tab) {
    if (tab.pending || tab.closing || tab.starting) return 'busy';
    return tab.failed ? 'failed' : tab.ended ? 'idle' : 'live';
  }

  function updateIndicator(tab) {
    const state = tabState(tab);
    const dot = tab.node.querySelector('.tab-state');
    const status = state === 'live' ? 'Connected' : state === 'busy' ?
      (tab.closing ? 'Closing…' : progressMessage(tab)) : tab.message;
    dot.dataset.state = state;
    dot.title = status;
    const identity = tab.alias ? tab.title + ' (' + tab.name + ')' : tab.title;
    tab.label.setAttribute('aria-label', identity + ' — ' + status);
    tab.label.title = identity + ' — ' + status + ' · Double-click to duplicate, right-click for actions';
  }

  function progressMessage(tab) {
    return {disconnect:'Disconnecting…', connect:'Connecting…', reconnect:'Reconnecting…'}[tab.pending] || tab.message;
  }

  function updateLabels() {
    for (const tab of tabs.values()) {
      const repeated = [...tabs.values()].some(other => other !== tab && other.serverId === tab.serverId);
      const suffix = tab.label.querySelector('small');
      tab.label.querySelector('span').textContent = tab.alias || tab.name;
      suffix.hidden = !!tab.alias || (!repeated && tab.number === 1);
      suffix.textContent = suffix.hidden ? '' : String(tab.number);
      tab.title = (tab.alias || tab.name) + (suffix.hidden ? '' : ' ' + tab.number);
      tab.node.querySelector('.tab-close').setAttribute('aria-label', 'Close tab ' + tab.title);
      updateIndicator(tab);
    }
    layoutTabs();
  }

  function updateArrows() {
    scrollLeft.disabled = tabList.scrollLeft <= 1;
    scrollRight.disabled = tabList.scrollLeft + tabList.clientWidth >= tabList.scrollWidth - 1;
  }

  function layoutTabs() {
    // Measure against the full strip so the arrows never create their own overflow.
    const fits = tabList.scrollWidth <= tabStrip.clientWidth;
    scrollLeft.hidden = scrollRight.hidden = fits;
    updateArrows();
  }

  function revealTab(node) {
    node.scrollIntoView({block: 'nearest', inline: 'nearest'});
    updateArrows();
  }

  function scrollTabs(backward) {
    const bounds = tabList.getBoundingClientRect();
    const nodes = [...tabList.children];
    if (backward) nodes.reverse();
    const clipped = nodes.find(node => {
      const rect = node.getBoundingClientRect();
      return backward ? rect.left < bounds.left - 1 : rect.right > bounds.right + 1;
    });
    if (clipped) revealTab(clipped);
  }

  for (const button of [scrollLeft, scrollRight]) {
    // Browsing the strip must not steal input from the selected terminal.
    button.addEventListener('mousedown', event => event.preventDefault());
    button.addEventListener('click', () => scrollTabs(button === scrollLeft));
  }
  tabList.addEventListener('scroll', updateArrows);
  tabStrip.addEventListener('wheel', event => {
    if (scrollLeft.hidden || event.ctrlKey || event.metaKey ||
        Math.abs(event.deltaX) >= Math.abs(event.deltaY)) return;
    event.preventDefault();
    const unit = event.deltaMode === WheelEvent.DOM_DELTA_LINE ? 16 :
      event.deltaMode === WheelEvent.DOM_DELTA_PAGE ? tabList.clientWidth : 1;
    tabList.scrollLeft += event.deltaY * unit;
  }, {passive: false});

  // Keep PTYs and terminal screens stationary. DOM order drives both keyboard
  // navigation and the choice of neighbor when the selected tab closes.
  function tabOrder() {
    return Array.from(tabList.children, node => tabs.get(node.dataset.tabId));
  }

  let drag = null;
  function markDrop() {
    const {x, node} = drag;
    const others = [...tabList.children].filter(item => item !== node);
    const before = others.find(item => {
      const bounds = item.getBoundingClientRect();
      return x < bounds.left + bounds.width / 2;
    }) || null;
    drag.marker?.classList.remove('drop-before', 'drop-after');
    drag.before = before;
    drag.marker = before || others.at(-1);
    if (node.nextElementSibling !== before) {
      drag.marker?.classList.add(before ? 'drop-before' : 'drop-after');
    }
  }

  function advanceDrag() {
    const box = tabList.getBoundingClientRect();
    const dx = drag.x < box.left + 24 ? -12 : drag.x > box.right - 24 ? 12 : 0;
    const previous = tabList.scrollLeft;
    if (dx) tabList.scrollLeft += dx;
    markDrop();
    drag.frame = tabList.scrollLeft !== previous ? requestAnimationFrame(advanceDrag) : 0;
  }

  function finishDrag(drop = false) {
    if (!drag) return;
    const {node, before, marker, frame, moving} = drag;
    drag = null;
    if (!moving) return;
    cancelAnimationFrame(frame);
    tabStrip.classList.remove('dragging');
    node.classList.remove('dragging');
    marker?.classList.remove('drop-before', 'drop-after');
    if (drop && node.nextElementSibling !== before) tabList.insertBefore(node, before);
    if (drop) revealTab(node);
    restoreInput();
  }

  tabList.addEventListener('pointerdown', event => {
    const label = event.target.closest('.label');
    if (!label || tabs.size < 2 || event.button !== 0 || event.ctrlKey || !event.isPrimary) return;
    drag = {node: label.parentElement, start: event.clientX, pointer: event.pointerId};
  });
  tabList.addEventListener('mousedown', event => {
    if (drag && event.button === 0) event.preventDefault();
  });
  window.addEventListener('pointermove', event => {
    if (event.pointerId !== drag?.pointer) return;
    if (!drag.moving) {
      if (Math.abs(event.clientX - drag.start) < 5) return;
      drag.moving = true;
      // Capture on the strip, never the label. A drop must not fire a tab click.
      tabList.setPointerCapture(event.pointerId);
      drag.node.classList.add('dragging');
      tabStrip.classList.add('dragging');
    }
    drag.x = event.clientX;
    if (!drag.frame) advanceDrag();
  });
  window.addEventListener('pointerup', event => {
    if (event.pointerId === drag?.pointer) finishDrag(true);
  });
  for (const name of ['blur', 'pointercancel', 'lostpointercapture']) {
    window.addEventListener(name, () => finishDrag());
  }

  function notice(message) {
    clearTimeout(noticeTimer);
    element('notice').textContent = message;
    element('notice').hidden = false;
    noticeTimer = setTimeout(() => { element('notice').hidden = true; }, 6000);
  }

  function restoreInput() {
    if (!active || pasteDialog.open || renameDialog.open || !picker.hidden || !tabMenu.hidden) return;
    if (active.ended) active.label.focus({preventScroll:true});
    else active.terminal.focus();
  }

  function dismissDialogs() {
    pendingPaste = null;
    pasteDialog.close();
    renameDialog.close();
    renameInput.value = '';
    element('pasteTarget').textContent = '';
    restoreInput();
  }

  element('rename').addEventListener('click', () => {
    tabMenu.hidden = true;
    if (!active) return;
    renameInput.value = active.alias || active.name;
    renameInput.placeholder = active.name;
    renameDialog.showModal();
    renameInput.select();
  });
  element('renameForm').addEventListener('submit', event => {
    event.preventDefault();
    if (!active || !renameDialog.open) return;
    const name = renameInput.value.replace(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g, '').trim();
    active.alias = name === active.name ? '' : name;
    updateLabels();
    revealTab(active.node);
    dismissDialogs();
  });
  for (const dialog of [renameDialog, pasteDialog]) {
    dialog.addEventListener('cancel', event => {
      event.preventDefault();
      dismissDialogs();
    });
  }
  element('renameCancel').addEventListener('click', dismissDialogs);
  element('pasteCancel').addEventListener('click', dismissDialogs);

  // Intercept before xterm's paste handler. Keep clipboard text out of the DOM
  // and forward confirmed input via xterm so bracketed paste still works.
  element('screens').addEventListener('paste', event => {
    const tab = active;
    event.preventDefault();
    event.stopPropagation();
    if (!tab || !tab.screen.contains(event.target)) return;
    if (unavailable('paste', tab) || tab.starting || tab.ended || pasteDialog.open || renameDialog.open) return;
    const text = event.clipboardData?.getData('text/plain');
    if (!text) return;
    if (text.length > 65536 || encoder.encode(text).length > 65536) {
      return notice('Paste up to 64 KiB at a time.');
    }
    if (/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x84\x86-\x9f]/.test(text)) {
      return notice('Paste blocked. Remove hidden control characters and try again.');
    }
    if (!/[\r\n\u0085\u2028\u2029]/.test(text)) {
      tab.terminal.paste(text);
      return;
    }
    pendingPaste = {tab, text};
    element('pasteTarget').textContent = tab.alias ? tab.title + ' (' + tab.name + ')' : tab.title;
    pasteDialog.showModal();
    element('pasteCancel').focus();
  }, true);
  element('pasteConfirm').addEventListener('click', () => {
    const request = pendingPaste;
    if (!request || !pasteDialog.open) return;
    dismissDialogs();
    if (active === request.tab && !active.ended && !unavailable('paste', active)) {
      active.terminal.paste(request.text);
    }
  });

  function renderStatus() {
    element('empty').hidden = !!active;
    element('status').hidden = !active;
    element('newTab').disabled = tabs.size >= maxTabs;
    element('menuNew').disabled = element('newTab').disabled;
    if (!active) return;
    const busy = active.pending || active.closing;
    updateIndicator(active);
    const message = progressMessage(active);
    element('statusText').textContent = message;
    element('statusText').title = message;
    element('connection').dataset.state = tabState(active);
    element('statusText').classList.toggle('failed', !busy && active.failed);
    for (const action of actions) element(action).disabled = unavailable(action, active);
    element('dimensions').textContent = active.terminal.cols + ' × ' + active.terminal.rows;
  }

  function unavailable(action, tab) {
    return Boolean(!tab || tab.pending || tab.closing ||
      (action === 'connect' && !tab.ended) || (action === 'disconnect' && tab.ended) ||
      (action === 'duplicate' && tabs.size >= maxTabs));
  }

  function run(action, tab) {
    tabMenu.hidden = true;
    if (action === 'duplicate' && tabs.size >= maxTabs) return notice('Close a tab before opening another terminal.');
    if (!tab || !tabs.has(tab.id) || unavailable(action, tab)) return;
    if (action !== 'duplicate') {
      tab.pending = action;
      tab.terminal.options.disableStdin = true;
    }
    renderStatus();
    post({action, id: tab.id});
  }

  function contextMenu(tab, x, y) {
    select(tab);
    tabMenu.hidden = false;
    tabMenu.style.left = Math.max(6, Math.min(x, innerWidth - tabMenu.offsetWidth - 6)) + 'px';
    tabMenu.style.top = Math.max(6, Math.min(y, innerHeight - tabMenu.offsetHeight - 6)) + 'px';
    tabMenu.querySelector('button:enabled')?.focus({preventScroll:true});
  }

  function size(tab, force = false) {
    if (tab !== active || tab.screen.hidden) return;
    if (tab.terminal.options.fontSize !== fontSize) tab.terminal.options.fontSize = fontSize;
    const dimensions = tab.fit.proposeDimensions();
    if (!dimensions) return;
    const cols = Math.min(512, dimensions.cols);
    const rows = Math.max(2, Math.min(300, dimensions.rows));
    const changed = cols !== tab.terminal.cols || rows !== tab.terminal.rows;
    if (changed) tab.terminal.resize(cols, rows);
    if (!tab.ended && (changed || force)) post({action: 'resize', id: tab.id, cols, rows});
    renderStatus();
  }

  function hidePicker() {
    picker.hidden = true;
    element('newTab').setAttribute('aria-expanded', 'false');
  }

  function select(tab) {
    if (pasteDialog.open || renameDialog.open) dismissDialogs();
    if (active !== tab) element('notice').hidden = true;
    tabMenu.hidden = true;
    hidePicker();
    active = tab;
    for (const other of tabs.values()) {
      const selected = other === tab;
      other.screen.hidden = !selected;
      other.node.classList.toggle('active', selected);
      other.label.setAttribute('aria-selected', String(selected));
      other.label.tabIndex = selected ? 0 : -1;
    }
    renderStatus();
    if (!tab) {
      element('choose').focus();
      return;
    }
    revealTab(tab.node);
    size(tab, true);
    restoreInput();
  }

  function remove(tab) {
    const order = tabOrder();
    const index = order.indexOf(tab);
    if (index < 0) return;
    finishDrag();
    if (tab === active && (pasteDialog.open || renameDialog.open)) dismissDialogs();
    tabs.delete(tab.id);
    tab.terminal.dispose();
    tab.node.remove();
    tab.screen.remove();
    updateLabels();
    if (!tabs.size && expanded) changeExpansion(false);
    if (tab === active) select(order[index + 1] || order[index - 1] || null);
    else renderStatus();
  }

  function closeTab(tab) {
    if (tab.closing) return;
    tab.closing = true;
    updateIndicator(tab);
    tab.terminal.options.disableStdin = true;
    renderStatus();
    post({action: 'close', id: tab.id});
  }

  function sendBytes(tab, bytes) {
    if (tab.starting || tab.ended || tab.closing || tab.pending) return;
    for (let start = 0; start < bytes.length; start += 8192) {
      const chunk = bytes.subarray(start, start + 8192);
      post({action: 'input', id: tab.id, inputID: tab.inputID, data: btoa(String.fromCharCode(...chunk))});
    }
  }

  function createTab(event) {
    const node = element('tabTemplate').content.firstElementChild.cloneNode(true);
    node.dataset.tabId = event.id;
    const label = node.querySelector('.label');
    const screen = document.createElement('div');
    screen.className = 'screen';
    screen.id = 'terminal-' + ++tabNumber;
    screen.setAttribute('role', 'tabpanel');
    label.id = 'tab-' + tabNumber;
    label.setAttribute('aria-controls', screen.id);
    screen.setAttribute('aria-labelledby', label.id);
    decorate(node, event);
    tabList.append(node);
    element('screens').append(screen);
    const terminal = new Terminal({
      theme: theme(), scrollback: 3000, cursorBlink: false, cursorInactiveStyle: 'outline',
      fontFamily: 'Menlo, Monaco, monospace', fontSize, lineHeight: 1.2,
      macOptionIsMeta: true, allowProposedApi: false, allowTransparency: false,
      linkHandler: null, minimumContrastRatio: 4.5
    });
    const fit = new FitAddon.FitAddon();
    terminal.loadAddon(fit);
    terminal.open(screen);
    // Keep clipboard, links, titles and tab labels under local user control.
    for (const code of [0, 1, 2, 8, 52]) terminal.parser.registerOscHandler(code, () => true);
    const used = new Set([...tabs.values()].filter(t => t.serverId === event.serverId).map(t => t.number));
    let number = 1;
    while (used.has(number)) number++;
    const tab = {id: event.id, serverId: event.serverId, number, node, screen, label, terminal, fit, closing: false};
    tabs.set(tab.id, tab);
    label.addEventListener('click', () => select(tab));
    const close = node.querySelector('.tab-close');
    // Keep keyboard input in the current terminal when closing a background tab.
    close.addEventListener('mousedown', event => {
      if (event.button === 0) event.preventDefault();
    });
    close.addEventListener('click', () => closeTab(tab));
    label.addEventListener('dblclick', event => {
      if (event.button !== 0 || event.ctrlKey) return;
      event.preventDefault();
      run('duplicate', tab);
    });
    node.addEventListener('contextmenu', event => {
      event.preventDefault();
      contextMenu(tab, event.clientX, event.clientY);
    });
    terminal.onData(data => sendBytes(tab, encoder.encode(data)));
    terminal.onBinary(data => sendBytes(tab, Uint8Array.from(data, ch => ch.charCodeAt(0))));
    return tab;
  }

  function opened(event) {
    finishDrag();
    element('notice').hidden = true;
    const existing = tabs.get(event.id);
    if (existing?.closing) return;
    const tab = existing || createTab(event);
    if (existing) {
      tab.terminal.reset();
      decorate(tab.node, event);
    }
    tab.name = event.name;
    tab.inputID = event.inputID;
    tab.ended = false;
    tab.failed = false;
    tab.starting = true;
    tab.pending = null;
    tab.message = 'Opening SSH…';
    tab.node.classList.remove('ended');
    tab.terminal.options.disableStdin = true;
    updateLabels();
    if (!existing || active === tab) select(tab);
    else post({action:'resize', id:tab.id, cols:tab.terminal.cols, rows:tab.terminal.rows});
  }

  function ended(tab, message, failed) {
    tab.message = message;
    tab.failed = failed;
    tab.ended = true;
    tab.starting = false;
    tab.pending = null;
    tab.terminal.options.disableStdin = true;
    tab.node.classList.add('ended');
    if (pendingPaste?.tab === tab) dismissDialogs();
    updateLabels();
    if (tab === active) renderStatus();
  }

  function renderChoices() {
    const query = search.value.trim().toLowerCase();
    const choices = element('choices');
    choices.replaceChildren();
    for (const session of sessions) {
      if (!session.name.toLowerCase().includes(query)) continue;
      const choice = element('tabTemplate').content.querySelector('.label').cloneNode(true);
      choice.querySelector('.tab-state').remove();
      choice.removeAttribute('role');
      choice.className = 'choice';
      decorate(choice, session);
      choice.addEventListener('click', () => {
        hidePicker();
        post({action: 'open', serverId: session.id});
      });
      choices.append(choice);
    }
    if (!choices.childElementCount) {
      const empty = document.createElement('p');
      empty.textContent = sessions.length ? 'No matching sessions' : 'Add a session in HopHarbor first.';
      choices.append(empty);
    }
  }

  function positionPicker() {
    const x = element('newTab').getBoundingClientRect().left;
    picker.style.left = Math.max(8, Math.min(x, innerWidth - picker.offsetWidth - 8)) + 'px';
  }

  function showPicker() {
    tabMenu.hidden = true;
    if (tabs.size >= maxTabs) return notice('Close a tab before opening another terminal.');
    picker.hidden = false;
    element('newTab').setAttribute('aria-expanded', 'true');
    search.value = '';
    renderChoices();
    positionPicker();
    search.focus();
    post({action: 'sessions'});
  }

  element('choose').addEventListener('click', showPicker);
  element('newTab').addEventListener('click', () => picker.hidden ? showPicker() : hidePicker());
  for (const action of actions) element(action).addEventListener('click', () => run(action, active));
  element('menuNew').addEventListener('click', showPicker);
  element('closeTab').addEventListener('click', () => {
    tabMenu.hidden = true;
    if (active) closeTab(active);
  });
  function setExpanded(value) {
    expanded = value;
    element('expand').querySelector('span').textContent = expanded ? 'Show sidebar' : 'Hide sidebar';
  }
  function changeExpansion(value) {
    setExpanded(value);
    post({action:'expand', expanded});
  }
  element('expand').addEventListener('click', () => {
    tabMenu.hidden = true;
    changeExpansion(!expanded);
    select(active);
  });
  tabMenu.addEventListener('keydown', event => {
    const items = [...tabMenu.querySelectorAll('button:enabled')];
    const index = items.indexOf(document.activeElement);
    let next;
    if (event.key === 'ArrowDown') next = (index + 1) % items.length;
    else if (event.key === 'ArrowUp') next = (index + items.length - 1) % items.length;
    else if (event.key === 'Home') next = 0;
    else if (event.key === 'End') next = items.length - 1;
    else if (event.key === 'Tab') { select(active); event.preventDefault(); return; }
    else return;
    event.preventDefault();
    items[next]?.focus();
  });
  window.addEventListener('blur', () => { tabMenu.hidden = true; });
  document.addEventListener('pointerdown', event => {
    if (!tabMenu.contains(event.target)) tabMenu.hidden = true;
    if (!picker.contains(event.target) && !element('newTab').contains(event.target)) hidePicker();
  });
  search.addEventListener('input', renderChoices);
  picker.addEventListener('keydown', event => {
    const choices = [...element('choices').querySelectorAll('button')];
    const index = choices.indexOf(document.activeElement);
    if (event.key === 'Escape') {
      event.preventDefault();
      hidePicker();
      if (active) active.terminal.focus();
      else element('choose').focus();
    } else if (event.key === 'Enter' && event.target === search) {
      event.preventDefault();
      choices[0]?.click();
    } else if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
      event.preventDefault();
      const next = index + (event.key === 'ArrowDown' ? 1 : -1);
      (choices[next] || search).focus();
    }
  });
  document.addEventListener('keydown', event => {
    const key = event.key.toLowerCase();
    if (drag?.moving && key === 'escape') {
      event.preventDefault();
      event.stopPropagation();
      finishDrag();
      return;
    }
    if (pasteDialog.open || renameDialog.open) {
      if (key === 'escape') {
        event.preventDefault();
        dismissDialogs();
      }
      return;
    }
    // Keep bare Ctrl combinations available to interactive shells. Shift
    // changes the printed digits and punctuation on many keyboard layouts.
    const shortcut = !event.altKey && !event.isComposing && (useCommand
      ? event.metaKey && !event.ctrlKey
      : event.ctrlKey && event.shiftKey && !event.metaKey);
    let commandKey = key;
    if (shortcut && !useCommand) {
      if (/^Digit[0-9]$/.test(event.code)) commandKey = event.code.slice(-1);
      else if (event.code === 'Minus') commandKey = '-';
      else if (event.code === 'Equal') commandKey = '=';
    }
    if (active && shortcut && ['=', '+', '-', '0'].includes(commandKey)) {
      event.preventDefault();
      event.stopPropagation();
      fontSize = commandKey === '0' ? defaultFontSize : Math.max(9, Math.min(28, fontSize + (commandKey === '-' ? -1 : 1)));
      size(active);
      return;
    }
    if (key === 'escape' && !tabMenu.hidden) select(active);
    else if (active && (key === 'contextmenu' || (event.shiftKey && key === 'f10'))) {
      const rect = active.node.getBoundingClientRect();
      contextMenu(active, rect.left + 5, rect.bottom);
    }
    else if (shortcut && commandKey === 't') showPicker();
    else if (shortcut && commandKey === 'd' && active) run('duplicate', active);
    else if (shortcut && commandKey === 'w' && active) closeTab(active);
    else if (shortcut && /^[1-8]$/.test(commandKey) && Number(commandKey) <= tabs.size) select(tabOrder()[Number(commandKey) - 1]);
    else if (event.ctrlKey && key === 'tab' && active) {
      const order = tabOrder();
      const target = (order.indexOf(active) + (event.shiftKey ? -1 : 1) + order.length) % order.length;
      select(order[target]);
    } else return;
    event.preventDefault();
    event.stopPropagation();
  }, true);
  const observer = new ResizeObserver(() => {
    if (active) size(active);
    if (!picker.hidden) positionPicker();
    if (!tabMenu.hidden) tabMenu.hidden = true;
  });
  observer.observe(element('screens'));
  const stripObserver = new ResizeObserver(() => {
    layoutTabs();
    if (active) revealTab(active.node);
  });
  stripObserver.observe(element('bar'));
  function updateTheme() {
    document.documentElement.dataset.theme = forcedTheme || (appearance.matches ? 'dark' : 'light');
    for (const tab of tabs.values()) tab.terminal.options.theme = theme();
  }
  appearance.addEventListener('change', updateTheme);
  updateTheme();

  function receive(event) {
    const tab = tabs.get(event.id);
    switch (event.type) {
      case 'suspend':
      case 'resume':
        finishDrag();
        if (pasteDialog.open) dismissDialogs();
        if (event.type === 'resume') {
          for (const item of tabs.values()) {
            if (event.inputIDs[item.id]) item.inputID = event.inputIDs[item.id];
          }
          if (active) size(active, true);
        }
        break;
      case 'theme':
        forcedTheme = ['light','dark'].includes(event.theme) ? event.theme : null;
        updateTheme();
        break;
      case 'focus':
        if (typeof event.expanded === 'boolean') setExpanded(event.expanded);
        if (picker.hidden && tabMenu.hidden && !renameDialog.open && !pasteDialog.open) select(active);
        break;
      case 'sessions':
        sessions = event.sessions;
        if (!picker.hidden) renderChoices();
        break;
      case 'opened':
        opened(event);
        break;
      case 'authenticated':
        if (!tab || tab.closing || tab.ended) break;
        if (tab.starting) {
          tab.starting = false;
          tab.terminal.options.disableStdin = !!tab.pending;
          tab.message = 'SSH';
          updateIndicator(tab);
          if (tab === active) renderStatus();
        }
        break;
      case 'output':
        if (!tab || tab.closing || tab.ended) break;
        const bytes = Uint8Array.from(atob(event.data), ch => ch.charCodeAt(0));
        return new Promise(resolve => tab.terminal.write(bytes, () => resolve(true)));
      case 'exit':
        if (tab) ended(tab, event.code ? 'SSH exited with code ' + event.code : 'Session ended', !!event.code);
        break;
      case 'disconnected':
        if (tab) ended(tab, 'Disconnected', false);
        break;
      case 'notice':
        if (tab) {
          tab.pending = null;
          tab.terminal.options.disableStdin = tab.starting || tab.ended || tab.closing;
          updateIndicator(tab);
          renderStatus();
        }
        notice(event.message);
        break;
      case 'error':
        if (tab) ended(tab, event.message, true);
        else notice(event.message);
        break;
      case 'closed':
        if (tab) remove(tab);
        break;
    }
    return true;
  }

  window.hopTerminal = Object.freeze({receive});
  if (window.webkit?.messageHandlers?.terminal) post({action: 'ready'});
  else notice('Open Terminal from the HopHarbor app.');
})();
