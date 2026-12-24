// PK95 File: the pages of the standalone web interface, in plain JS on top of pk95-ui.js (PK95 Design), which brings
// dialogs, confirm, toast, tables, dropdowns and the connection notice. The pages are static frames (web/pages/*.html);
// this file fills them from the app's own API with the session cookie and the CSRF token, and keeps them current
// without touching an open dialog or unsaved input (the pattern of PK95 Time's time.js).
(() => {
    'use strict';

    const $ = (sel, root = document) => root.querySelector(sel);
    const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
    const ui = () => window.pk95ui;
    const toast = (kind, text) => ui().toast(kind, text);

    // ------------------------------------------------------------------ building blocks

    // h: an element with attributes and children; text is always text, never HTML
    function h(tag, attrs = {}, ...kids) {
        const el = document.createElement(tag);
        for (const [k, v] of Object.entries(attrs)) {
            if (v === false || v === null || v === undefined) continue;
            if (k === 'class') el.className = v;
            else if (k === 'dataset') Object.assign(el.dataset, v);
            else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
            else el.setAttribute(k, v === true ? '' : String(v));
        }
        for (const kid of kids.flat()) if (kid !== null && kid !== undefined && kid !== false) el.append(kid instanceof Node ? kid : String(kid));
        return el;
    }
    const sprite = () => ($('svg.pk-icon use')?.getAttribute('href') || '/ui/icons.svg').split('#')[0];
    function ico(name) {
        const span = document.createElement('span');
        span.innerHTML = '<svg class="pk-icon" aria-hidden="true"><use href="' + sprite() + '#' + name + '"/></svg>';
        return span.firstChild;
    }
    const badge = (text, tone, busy) => h('span', { class: 'pk-badge' + (tone ? ' pk-badge--' + tone : '') + (busy ? ' pk-badge--busy' : '') }, text);
    const state = (text, tone) => h('span', { class: 'pk-state' + (tone ? ' pk-state--' + tone : '') }, text);
    const iconButton = (name, label, tip, attrs = {}, red = false) =>
        h('button', { type: 'button', class: 'pk-iconbtn' + (red ? ' pk-iconbtn--red' : ''), 'aria-label': label, 'data-pk-tip': tip, ...attrs }, ico(name));
    // a path or name that breaks after \ and . (site/bausteine/tabellen.html: wbr); only a part longer than the column
    // breaks inside (pk-break--any, which also lets a table column shrink)
    function breakable(value) {
        const out = [];
        for (const part of String(value).split(/(?<=[\\.])/)) out.push(part, h('wbr'));
        out.pop();
        return out;
    }
    function copyValue(text) {
        return h('span', { class: 'pk-copyvalue' }, h('span', { class: 'pk-mono pk-break--any' }, breakable(text)),
            iconButton('copy', text + ' kopieren', 'Kopieren', { 'data-pk-copy': text }));
    }
    function show(el, on) { if (el) el.hidden = !on; }
    function text(el, value) { if (el) el.textContent = value; }

    // usage: the bar of PK95 Design, yellow from 80 %, red from 90 %, the number beside it
    function usageBar(percent, label) {
        const p = Math.max(0, Math.min(100, Math.round(percent)));
        const bar = h('div', { class: 'pk-bar ' + (p >= 90 ? 'pk-bar--red' : p >= 80 ? 'pk-bar--yellow' : 'pk-bar--green'), role: 'img', 'aria-label': label || p + ' %' }, h('span'));
        bar.style.setProperty('--pk-value', p + '%');
        return h('div', { class: 'pk-usage' }, bar, h('span', {}, p + ' %'));
    }

    // ------------------------------------------------------------------ formatting

    const fmt = {
        // 1024-based, one decimal from MB, German separators (as Core's Format::bytes)
        bytes(value) {
            if (typeof value !== 'number' || !isFinite(value)) return '—';
            let n = value;
            for (const unit of ['B', 'KB', 'MB', 'GB', 'TB', 'PB']) {
                if (n < 1024 || unit === 'PB') {
                    const digits = unit === 'B' || unit === 'KB' ? 0 : 1;
                    return n.toLocaleString('de-DE', { minimumFractionDigits: digits, maximumFractionDigits: digits }) + '\u00a0' + unit;  // never broken
                }
                n /= 1024;
            }
            return '—';
        },
        // d.m.Y, H:i
        when(ms) {
            if (!ms) return '–';
            const d = new Date(ms);
            const p = (x) => String(x).padStart(2, '0');
            return `${p(d.getDate())}.${p(d.getMonth() + 1)}.${d.getFullYear()}, ${p(d.getHours())}:${p(d.getMinutes())}`;
        },
        int(n) { return (Number(n) || 0).toLocaleString('de-DE'); },
    };
    const ACCESS = { read: 'Lesen', change: 'Ändern', full: 'Vollzugriff' };
    const WEEKDAYS = [[1, 'Mo'], [2, 'Di'], [3, 'Mi'], [4, 'Do'], [5, 'Fr'], [6, 'Sa'], [7, 'So']];
    const GIB = 1024 ** 3;

    // ------------------------------------------------------------------ the API

    class ApiError extends Error {
        constructor(status, message, data) {
            super(message);
            this.status = status;
            this.data = data;
        }
    }

    const csrf = () => $('meta[name="csrf-token"]')?.content || $('input[name="csrf_token"]')?.value || '';

    // api: JSON in and out. Without a connection the design's notice appears; an expired session (401) goes to the
    // login, or with unsaved input shows a notice (loggedOut). Signed in again in another tab, a refused write fetches
    // the new CSRF token and is sent once more.
    async function api(path, { method = 'GET', body, again = false } = {}) {
        const headers = { Accept: 'application/json', 'X-CSRF-Token': csrf() };
        if (body !== undefined) headers['Content-Type'] = 'application/json';
        let res;
        try {
            res = await fetch(path, { method, credentials: 'same-origin', headers, body: body === undefined ? undefined : JSON.stringify(body) });
        } catch {
            ui().checkConnection();
            throw new ApiError(0, 'PK95 File ist gerade nicht erreichbar. Deine Eingaben bleiben stehen.');
        }
        const raw = await res.text();
        let data = null;
        try { data = raw ? JSON.parse(raw) : null; } catch { data = raw; }
        if (res.status === 401 && !path.startsWith('/login')) loggedOut();
        if (res.status === 403 && method !== 'GET' && !again && !path.startsWith('/login') && await freshToken()) {
            return api(path, { method, body, again: true });
        }
        if (res.status >= 502) ui().checkConnection();
        if (res.ok) $('[data-logged-out]')?.remove();
        const reason = data && typeof data === 'object' && (data.error || data.message);
        if (!res.ok) throw new ApiError(res.status, reason || (res.status >= 502 ? 'PK95 File ist gerade nicht erreichbar. Deine Eingaben bleiben stehen.'
            : 'Fehler ' + res.status + '.'), data);
        return data;
    }

    // ------------------------------------------------------------------ unsaved input

    // the page forms that note their unsaved changes (dialogs have pk95-ui's own marker)
    const PAGE_FORMS = '[data-settings-form], [data-setup-form], [data-passkey-add], [data-passkey-confirm]';
    for (const name of ['input', 'change']) {
        document.addEventListener(name, (e) => {
            const form = e.target.closest?.('form');
            if (form && form.matches(PAGE_FORMS) && !e.target.matches('[type="search"]')) form.dataset.dirty = '1';
        });
    }
    const saved = (form) => { delete form.dataset.dirty; };
    const unsaved = () => !!document.querySelector('form[data-dirty], dialog[open][data-dirty]');

    // loggedOut: the session is gone (a restart, idle too long). With unsaved input the page stays and says so, the
    // login opens beside it; otherwise straight to the login.
    function loggedOut() {
        if (!unsaved()) {
            location.href = '/login';
            return;
        }
        if ($('[data-logged-out]')) return;
        const note = h('div', { class: 'pk-note pk-note--red', role: 'alert', 'data-logged-out': true },
            h('div', {}, h('b', {}, 'Du bist abgemeldet'), 'Kopiere deine Eingaben und melde dich neu an.'),
            h('a', { class: 'pk-btn pk-btn--plain pk-btn--small', href: '/login', target: '_blank', rel: 'noopener' }, 'Neu anmelden'));
        ($('dialog[open] .pk-dialog__body') || $('[data-page]'))?.prepend(note);
    }

    // freshToken: the CSRF token of the current session (after signing in again in another tab); true when it changed
    async function freshToken() {
        try {
            const res = await fetch(location.pathname, { credentials: 'same-origin', headers: { Accept: 'text/html' } });
            if (!res.ok || res.redirected) return false;
            const token = new DOMParser().parseFromString(await res.text(), 'text/html').querySelector('meta[name="csrf-token"]')?.content;
            const meta = $('meta[name="csrf-token"]');
            if (!token || !meta || token === meta.content) return false;
            meta.content = token;
            $$('input[name="csrf_token"]').forEach((i) => { i.value = token; });
            return true;
        } catch {
            return false;
        }
    }

    // busy: the button turns busy while fn runs (site/bausteine/knoepfe.html → Beschäftigt)
    async function busy(button, fn) {
        if (button?.disabled) return undefined;
        button?.setAttribute('aria-busy', 'true');
        if (button) button.disabled = true;
        try {
            return await fn();
        } finally {
            button?.removeAttribute('aria-busy');
            if (button) button.disabled = false;
        }
    }

    // ------------------------------------------------------------------ field errors

    let errorIDs = 0;
    function clearErrors(form) {
        $$('[data-error]', form).forEach((slot) => { slot.hidden = true; slot.textContent = ''; });
        $$('[aria-invalid="true"]', form).forEach((c) => c.removeAttribute('aria-invalid'));
    }
    const control = (form, key) => form.querySelector('[data-key="' + CSS.escape(key) + '"]:not([disabled])')
        || form.querySelector('[name="' + CSS.escape(key) + '"]:not([disabled]):not([type="hidden"])');

    // fieldError: the message under the field (site/bausteine/formulare.html); false without a place for it
    function fieldError(form, key, msg) {
        const slot = form.querySelector('[data-error="' + CSS.escape(key) + '"]');
        if (!slot) return false;
        slot.id ||= 'file-error-' + ++errorIDs;
        slot.replaceChildren(ico('warn'), ' ' + msg);
        slot.hidden = false;
        const c = control(form, key);
        if (c) {
            c.setAttribute('aria-invalid', 'true');
            c.setAttribute('aria-describedby', slot.id);
        }
        return true;
    }

    // fail: the field errors of a 422 at their fields, everything else as a message
    function fail(e, form, map = (k) => k) {
        const fields = e?.status === 422 && e.data && typeof e.data === 'object' ? e.data.fields : null;
        if (form && fields && Object.keys(fields).length > 0) {
            let shown = false;
            for (const [k, v] of Object.entries(fields)) shown = fieldError(form, map(k), v) || shown;
            if (shown) {
                form.querySelector('[aria-invalid="true"]')?.focus();
                return;
            }
        }
        toast('error', e?.message || 'PK95 File antwortet nicht.');
    }

    document.addEventListener('input', (e) => {
        const c = e.target;
        if (!(c instanceof Element) || c.getAttribute('aria-invalid') !== 'true' || !c.form) return;
        const slot = c.form.querySelector('[data-error="' + CSS.escape(c.dataset.key || c.name) + '"]');
        if (slot) slot.hidden = true;
        c.removeAttribute('aria-invalid');
    });

    // ------------------------------------------------------------------ live refresh

    // pageBusy: a dialog, unsaved input, a hidden tab or a focused field: the page is not refreshed by itself now
    function pageBusy() {
        if (document.hidden || document.querySelector('dialog[open]') || unsaved()) return true;
        const a = document.activeElement;
        return !!(a && a.closest('[data-page]') && a.matches('input:not([type="search"]), select, textarea, .pk-combo *'));
    }

    let current = null;   // the page object: { load(), next() }
    let refreshTimer = null;
    function scheduleRefresh(seconds) {
        clearTimeout(refreshTimer);
        const s = seconds ?? Number($('[data-page]')?.dataset.refresh || 0);
        if (!current || s <= 0) return;
        refreshTimer = setTimeout(async () => {
            if (!pageBusy()) await current.load();
            scheduleRefresh(current.next?.());
        }, s * 1000);
    }
    document.addEventListener('pk-online', () => { if (current && !pageBusy()) current.load(); });
    document.addEventListener('visibilitychange', () => { if (!document.hidden && current && !pageBusy()) current.load(); });

    // loadFailed: a page could not be loaded; the note on top says why and offers a reload
    function loadFailed(page, e) {
        const note = $('[data-load-error]', page);
        if (!note) return;
        text($('span', note), e.message || 'Keine Antwort.');
        show(note, true);
        show($('[data-loading]', page), false);
    }

    // keep: re-sort a table as the user sorted it and filter it by its search field again
    function keep(table) {
        const th = $('th[aria-sort]', table);
        if (th && th.querySelector('button')) ui().sort(table, th.cellIndex, th.getAttribute('aria-sort'));
        const search = $('[data-pk-filter="#' + table.id + '"]');
        if (search && search.value) search.dispatchEvent(new Event('input', { bubbles: true }));
    }

    // ------------------------------------------------------------------ Dateiserver

    function serverPage(page) {
        let setup = null;
        let status = null;
        let dash = null;
        let settingsFilled = false;
        let formFilled = false;
        const form = $('[data-setup-form]', page);
        const ipInput = $('input[data-mode-field="managed"]', form);
        const ipSelect = $('select[data-mode-field="existing"]', form);
        const settingsForm = $('[data-settings-form]', page);
        const rejoin = $('#rejoin', page);

        // site/bausteine/badges.html: running green, starting blue, stopped grey; "restarting" follows a crash: red
        const SERVICES = { running: ['Läuft', 'green'], starting: ['Startet', 'blue'], restarting: ['Fehler', 'red', 'wird neu gestartet'],
            backup: ['Pausiert', '', 'Sicherung läuft'], stopped: ['Gestoppt', ''] };
        // where each warning of the dashboard is fixed (docs/api.md → warnings[].code)
        const FIX = { soft_quota: ['/freigaben', 'Zu den Freigaben'], permissions: ['/freigaben', 'Zu den Freigaben'],
            permissions_incomplete: ['/freigaben', 'Zu den Freigaben'], snapshot: ['/freigaben', 'Zu den Freigaben'],
            trust: ['rejoin', 'Neu beitreten'], rejoin: ['rejoin', 'Neu beitreten'] };

        const defaults = () => (setup && setup.defaults) || {};
        const storage = () => (setup && setup.storage) || {};
        const existingIps = () => (defaults().host_ips || []).filter((ip) => ip !== form.elements.dc_ip.value.trim());

        // the join fields: odj or user and password; hidden fields are disabled, so nothing of them is sent
        function joinFields(f) {
            const odj = f.elements.join.value === 'odj';
            for (const box of $$('[data-join]', f)) {
                const on = box.dataset.join === (odj ? 'odj' : 'password');
                box.hidden = !on;
                $$('input, textarea', box).forEach((c) => { c.disabled = !on; });
            }
        }
        function ipMode() {
            const existing = form.elements.ip_mode.value === 'existing';
            ipInput.hidden = existing; ipInput.disabled = existing;
            ipSelect.hidden = !existing; ipSelect.disabled = !existing;
            if (existing) {
                const ips = existingIps();
                ipSelect.replaceChildren(...(ips.length ? ips.map((ip) => new Option(ip, ip)) : [new Option('Keine weitere Adresse auf dem Host', '')]));
                ipSelect.dispatchEvent(new Event('pk-sync'));
            }
            const d = defaults();
            text($('[data-ip-source]', form), (existing ? 'Eine Adresse, die auf dem Host schon eingerichtet ist.'
                : d.ip_source === 'env' ? 'Vorschlag aus PK95FILE_DEFAULT_IP.'
                : d.ip_source === 'probe' ? 'Vorschlag: die erste freie Adresse nach der des Hosts. Sie muss außerhalb des DHCP-Bereichs des Routers liegen.'
                : 'Keine freie Adresse gefunden. Trage eine Adresse außerhalb des DHCP-Bereichs ein.')
                + (d.subnet ? ` Netz ${d.subnet}${d.interface ? ' auf ' + d.interface : ''}.` : ''));
            show($('[data-ip-result]', form), false);
        }
        function hostHelp() {
            const host = form.elements.hostname.value.trim() || 'files';
            const realm = form.elements.realm.value.trim() || '<Domäne>';
            text($('[data-host-help]', form), 'Bis 15 Zeichen. Die Freigaben heißen dann \\\\' + host + '.' + realm + '\\…');
        }

        function renderSetup() {
            const st = setup.state;
            const s = storage();
            show($('[data-setup-running]', page), st === 'joining');
            show($('[data-setup-failed]', page), st === 'failed');
            text($('[data-setup-error]', page), setup.error || 'Ohne Fehlermeldung.');
            show(form, st !== 'joining');
            text($('[data-storage-path]', page), s.path || '/srv/files');
            text($('[data-storage-fs]', page), s.fs_type || '–');
            text($('[data-storage-space]', page), `${fmt.bytes(s.free_bytes)} frei von ${fmt.bytes(s.total_bytes)}` + (s.on_system_disk ? ', auf der Systemplatte' : ''));
            $('[data-storage-xattr]', page).replaceChildren(state(s.xattr ? 'Ja' : 'Nein', s.xattr ? 'green' : 'red'));
            $('[data-storage-hardlinks]', page).replaceChildren(state(s.hardlinks ? 'Ja' : 'Nein', s.hardlinks ? 'green' : 'red'));
            $('[data-storage-notes]', page).replaceChildren(
                ...(s.problems || []).map((p) => h('div', { class: 'pk-note pk-note--red', 'data-storage-problem': true }, h('div', { class: 'pk-break--any' }, p))),
                ...(s.warnings || []).map((w) => h('div', { class: 'pk-note pk-note--yellow', 'data-storage-warning': true }, h('div', { class: 'pk-break--any' }, w))));
            show($('[data-system-disk]', page), !!s.on_system_disk);
            if (!formFilled && !form.dataset.dirty) {
                formFilled = true;
                form.elements.hostname.value = defaults().hostname || 'files';
                ipInput.value = defaults().ip || '';
                joinFields(form);
                ipMode();
            }
            hostHelp();
            const blocking = (s.problems || []).filter((p) => !/Systemplatte/.test(p) || !form.elements.allow_system_disk.checked);
            $('[data-start-setup]', page).disabled = blocking.length > 0;
            text($('[data-start-setup]', page), st === 'failed' ? 'Erneut einrichten' : 'Dateiserver einrichten');
            const lines = setup.log || [];
            show($('[data-setup-log-box]', page), lines.length > 0);
            text($('[data-setup-log]', page), lines.join('\n'));
            if (st === 'joining') $('[data-setup-log-box]', page).open = true;
        }

        function renderWarnings() {
            $('[data-warnings]', page).replaceChildren(...(dash.warnings || []).map((w) => {
                const fix = FIX[w.code];
                const red = w.level === 'critical';
                return h('div', { class: 'pk-note ' + (red ? 'pk-note--red' : 'pk-note--yellow'), role: red ? 'alert' : null, 'data-warning': w.code },
                    h('div', {}, w.message || w.code),
                    fix && (fix[0] === 'rejoin'
                        ? h('button', { type: 'button', class: 'pk-btn pk-btn--plain pk-btn--small', 'data-rejoin-open': true }, fix[1])
                        : h('a', { class: 'pk-btn pk-btn--plain pk-btn--small', href: fix[0] }, fix[1])));
            }));
        }

        function renderStorage() {
            const s = dash.storage || {};
            const total = s.total_bytes || 0;
            const free = s.free_bytes || 0;
            const used = Math.max(0, total - free);
            const p = Math.round(total ? used / total * 100 : 0);
            text($('[data-storage-free]', page), `${fmt.bytes(free)} frei von ${fmt.bytes(total)}`);
            const bar = $('[data-storage-bar]', page);
            bar.className = 'pk-bar ' + (p >= 90 ? 'pk-bar--red' : p >= 80 ? 'pk-bar--yellow' : 'pk-bar--green');
            bar.style.setProperty('--pk-value', p + '%');
            bar.setAttribute('aria-label', `${p} % belegt`);
            text($('[data-storage-percent]', page), p + ' %');
            const known = (s.share_bytes || 0) + (s.snapshot_bytes || 0) + (s.recycle_bytes || 0);
            const parts = [['Freigaben', s.share_bytes || 0], ['Vorgängerversionen', s.snapshot_bytes || 0], ['Papierkorb', s.recycle_bytes || 0],
                ['Sonstiges', Math.max(0, used - known)], ['Frei', free]];
            $('[data-storage-parts] tbody', page).replaceChildren(...parts.map(([label, bytes]) => h('tr', {},
                h('td', {}, label), h('td', { class: 'pk-table__num pk-nowrap', 'data-label': 'Größe' }, fmt.bytes(bytes)),
                h('td', { class: 'pk-table__num pk-nowrap', 'data-label': 'Anteil' }, total ? (bytes / total * 100).toLocaleString('de-DE', { maximumFractionDigits: 1 }) + ' %' : '–'))));
            const scanned = $('[data-storage-scanned]', page);
            show(scanned, !!s.scanned_at);
            text(scanned, `Belegung der Freigaben vom ${fmt.when(s.scanned_at)}, freier Platz aktuell.`);
        }

        function renderStatus() {
            for (const key of ['smbd', 'winbindd']) {
                const [label, tone, more] = SERVICES[status[key].state] || [status[key].state || 'Unbekannt', ''];
                $('[data-service="' + key + '"]', page).replaceChildren(badge(label, tone, tone === 'blue'),
                    more ? h('small', { class: 'pk-muted' }, ' ' + more) : '');
            }
            const t = status.trust || {};
            $('[data-trust]', page).replaceChildren(badge(t.ok ? 'In Ordnung' : 'Fehler', t.ok ? 'green' : 'red'), t.ok || !t.message ? '' : ' ' + t.message);
            const ip = status.ip || {};
            $('[data-ip]', page).replaceChildren(h('span', { class: 'pk-mono pk-nowrap' }, ip.address || '–'), ' ',
                ip.conflict ? badge('Doppelt vergeben', 'red') : ip.present ? badge('Aktiv', 'green') : badge('Fehlt', 'red'),
                h('small', { class: 'pk-muted' }, ' ' + (ip.mode === 'existing' ? 'auf dem Host eingerichtet' : 'von PK95 File') + (ip.interface ? ' auf ' + ip.interface : '')));
            const server = setup.server || status.server || {};
            text($('[data-server-fqdn]', page), server.fqdn || '—');
            text($('[data-server-domain]', page), [server.realm, server.workgroup].filter(Boolean).join(' · ') || '—');
            text($('[data-server-dc]', page), (server.dc && typeof server.dc === 'object' ? server.dc.hostname : server.dc) || '—');
            const notes = [];
            for (const key of ['smbd', 'winbindd']) if (status[key].last_exit) notes.push(h('p', { class: 'pk-help' }, `${key} zuletzt beendet: ${status[key].last_exit}`));
            if (status.idmap && status.idmap.warning) notes.push(h('div', { class: 'pk-note pk-note--yellow', 'data-idmap-warning': true }, h('div', {}, h('b', {}, 'Unix-IDs'), status.idmap.warning)));
            $('[data-status-notes]', page).replaceChildren(...notes);
        }

        function renderFigures() {
            for (const key of ['shares', 'sessions', 'open_files']) text($('[data-figure="' + key + '"]', page), fmt.int(dash[key]));
            const sn = dash.snapshots || {};
            text($('[data-figure="snapshots"]', page), fmt.int(sn.count));
            const failed = sn.last_run_at && !sn.last_ok;
            $('[data-figure-icon="snapshots"]', page).className = 'pk-tile__icon' + (failed ? ' pk-tile__icon--red' : '');
            text($('[data-snapshots-text]', page), 'Vorgängerversionen · ' + (!sn.last_run_at ? 'noch keine erstellt'
                : failed ? 'zuletzt fehlgeschlagen' : 'zuletzt ' + fmt.when(sn.last_run_at)));
        }

        function fillSettings(s) {
            for (const k of ['scan_interval_minutes', 'disk_warn_percent', 'disk_critical_percent', 'snapshot_min_free_percent']) settingsForm.elements[k].value = s[k];
            for (const k of ['smb_encryption', 'min_protocol']) {
                settingsForm.elements[k].value = s[k];
                settingsForm.elements[k].dispatchEvent(new Event('pk-sync'));
            }
            settingsForm.elements.macos.checked = !!s.macos;
            saved(settingsForm);
        }

        async function load() {
            try {
                setup = await api('/api/setup');
                const ready = setup.state === 'ready';
                if (ready) {
                    [status, dash] = await Promise.all([api('/api/status'), api('/api/dashboard')]);
                    if (!settingsFilled && !settingsForm.dataset.dirty) {
                        fillSettings(await api('/api/settings'));
                        settingsFilled = true;
                    }
                }
                show($('[data-load-error]', page), false);
                show($('[data-loading]', page), false);
                show($('[data-setup]', page), !ready);
                show($('[data-ready]', page), ready);
                show($('[data-rejoin-open]', page), ready);
                const s = setup.server;
                text($('[data-sub]', page), ready && s ? `${s.fqdn || ''} · ${s.ip || (status?.ip?.address || '')}` : setup.state === 'joining' ? 'Tritt der Domäne bei …' : 'Noch nicht eingerichtet');
                if (ready) {
                    renderWarnings();
                    renderFigures();
                    renderStorage();
                    renderStatus();
                } else renderSetup();
            } catch (e) {
                if (e.status !== 401) loadFailed(page, e);
            }
        }

        function joinBody(f) {
            return f.elements.join.value === 'odj' ? { odj: f.elements.odj.value.trim() }
                : { join_user: f.elements.join_user.value.trim(), join_password: f.elements.join_password.value };
        }
        function body() {
            const f = form.elements;
            return { hostname: f.hostname.value.trim().toLowerCase(), ip: control(form, 'ip')?.value.trim() || '', ip_mode: f.ip_mode.value,
                realm: f.realm.value.trim().toLowerCase(), workgroup: f.workgroup.value.trim().toUpperCase(),
                dc: { hostname: f.dc_hostname.value.trim().toLowerCase(), ip: f.dc_ip.value.trim() }, allow_system_disk: f.allow_system_disk.checked,
                ...joinBody(form) };
        }
        // the secrets leave the form as soon as they are sent
        function forget(f) {
            f.elements.odj.value = '';
            f.elements.join_password.value = '';
        }

        form.addEventListener('change', (e) => {
            if (e.target.name === 'join') joinFields(form);
            if (e.target.name === 'ip_mode') {
                ipInput.value = form.elements.ip_mode.value === 'managed' ? (defaults().ip || '') : '';
                ipMode();
            }
            if (e.target.name === 'allow_system_disk' && setup) renderSetup();
        });
        form.addEventListener('input', (e) => {
            if (['hostname', 'realm'].includes(e.target.name)) hostHelp();
            if (e.target.name === 'ip') show($('[data-ip-result]', form), false);
        });
        $('[data-ip-check]', form).addEventListener('click', (e) => busy(e.currentTarget, async () => {
            clearErrors(form);
            const ip = control(form, 'ip')?.value.trim() || '';
            if (!ip) { fieldError(form, 'ip', 'Bitte eine IP-Adresse angeben.'); return; }
            try {
                const r = await api(`/api/setup/ip-check?ip=${encodeURIComponent(ip)}&mode=${form.elements.ip_mode.value}`);
                const out = $('[data-ip-result]', form);
                out.replaceChildren(state(r.message || (r.ok ? `Die Adresse ${r.ip} ist frei.` : 'Die Adresse ist nicht frei.'), r.ok ? 'green' : 'red'));
                show(out, true);
            } catch (x) { fail(x, form); }
        }));
        form.addEventListener('submit', (e) => {
            e.preventDefault();
            busy(e.submitter, async () => {
                clearErrors(form);
                try {
                    await api('/api/setup', { method: 'POST', body: body() });
                    forget(form);
                    saved(form);
                    await load();
                    scheduleRefresh(2);
                } catch (x) { fail(x, form); }
            });
        });

        settingsForm.addEventListener('submit', (e) => {
            e.preventDefault();
            busy(e.submitter, async () => {
                clearErrors(settingsForm);
                const f = settingsForm.elements;
                const b = {};
                for (const k of ['scan_interval_minutes', 'disk_warn_percent', 'disk_critical_percent', 'snapshot_min_free_percent']) b[k] = Number(f[k].value);
                for (const k of ['smb_encryption', 'min_protocol']) b[k] = f[k].value;
                b.macos = f.macos.checked;
                try {
                    const res = await api('/api/settings', { method: 'PUT', body: b });
                    const notice = $('[data-settings-notice]', settingsForm);
                    text($('span', notice), res.notice || '');
                    show(notice, !!res.notice);
                    fillSettings(res);
                    toast('success', 'Gespeichert.');
                } catch (x) { fail(x, settingsForm); }
            });
        });

        // rejoin: the dialog; only X and "Abbrechen" close it (pk95-ui)
        const rejoinForm = $('[data-rejoin-form]', rejoin);
        page.addEventListener('click', (e) => {
            if (!e.target.closest('[data-rejoin-open]')) return;
            rejoinForm.reset();
            clearErrors(rejoinForm);
            joinFields(rejoinForm);
            delete rejoin.dataset.dirty;
            rejoin.showModal();
            rejoinForm.elements.join.focus();
        });
        rejoinForm.addEventListener('change', (e) => { if (e.target.name === 'join') joinFields(rejoinForm); });
        rejoinForm.addEventListener('submit', (e) => {
            e.preventDefault();
            busy(e.submitter, async () => {
                clearErrors(rejoinForm);
                try {
                    await api('/api/join', { method: 'POST', body: joinBody(rejoinForm) });
                    forget(rejoinForm);
                    delete rejoin.dataset.dirty;
                    rejoin.close();
                    toast('success', 'Der Dateiserver tritt neu bei.');
                    await load();
                    scheduleRefresh(2);
                } catch (x) { fail(x, rejoinForm); }
            });
        });

        return { load, next: () => (setup && setup.state === 'joining' ? 2 : undefined) };
    }

    // ------------------------------------------------------------------ Freigaben

    function sharesPage(page) {
        let shares = [];
        let jobs = {};          // share name (lower case) → its running or queued job
        let jobTimer = null;
        const table = $('#shares', page);
        const dialog = $('#share-dialog', page);
        const form = $('[data-share-form]', dialog);
        const del = $('#share-delete', page);
        const delForm = $('[data-delete-form]', del);
        const snapDialog = $('#snapshots-dialog', page);
        let editing = null;     // null: a new share, else its name
        let deleting = null;
        let snapshotsFor = null;

        const STATUS = { ok: ['Aktiv', 'green'], soft_quota_warning: ['Kontingent fast voll', 'yellow'],
            soft_quota_exceeded: ['Kontingent überschritten', 'red'], locked: ['Schreibgeschützt', 'red'], disabled: ['Deaktiviert', ''] };
        const JOBS = { permissions: 'Rechte werden übertragen', snapshot: 'Vorgängerversion wird angelegt', snapshot_delete: 'Vorgängerversion wird gelöscht',
            restore: 'Wird wiederhergestellt', recycle_restore: 'Papierkorb: wird wiederhergestellt', recycle_empty: 'Papierkorb wird geleert' };

        const rights = (sh) => (sh.permissions || []).map((p) => {
            let n = p.name || p.sid;
            n = n.includes('\\') ? n.slice(n.lastIndexOf('\\') + 1) : n;
            return `${n}: ${ACCESS[p.access] || p.access}`;
        }).join(', ') || 'Nur Administratoren';

        function statusCell(sh) {
            const [label, tone] = STATUS[sh.status || 'ok'] || [sh.status || '–', ''];
            const job = jobs[sh.name.toLowerCase()];
            return [h('span', { 'data-status': sh.status }, badge(label, tone)),
                job ? h('span', { 'data-job': job.kind, title: JOBS[job.kind] || job.kind }, ' ', badge('Wird ausgeführt', 'blue', true)) : null];
        }

        function row(sh) {
            const used = (sh.usage && sh.usage.bytes) || 0;
            const quota = (sh.soft_quota && sh.soft_quota.size_bytes) || 0;
            const unresolved = (sh.permissions || []).filter((p) => p.unresolved).length;
            const name = sh.name;
            return h('tr', { 'data-share': name, class: sh.enabled === false ? 'pk-table__off' : null },
                h('td', { class: 'pk-break--any', 'data-value': name.toLowerCase() },
                    h('button', { type: 'button', class: 'pk-link', 'data-share-edit': name }, breakable(name)),
                    sh.hidden ? [' ', h('span', { class: 'pk-tag' }, 'versteckt')] : null,
                    sh.description ? h('small', {}, sh.description) : null,
                    unresolved ? h('small', { 'data-unresolved': true }, state(unresolved === 1 ? 'Ein Recht gehört zu einer gelöschten Gruppe.' : `${unresolved} Rechte gehören zu gelöschten Gruppen.`, 'yellow')) : null,
                    h('small', { class: 'pk-alt-1440 pk-mono' }, breakable(sh.unc)),
                    h('small', { class: 'pk-alt-1280' }, breakable(rights(sh))),
                    h('small', { class: 'pk-alt-800', 'data-status-cell': true }, statusCell(sh))),
                h('td', { class: 'pk-col-1440', 'data-label': 'Pfad' }, copyValue(sh.unc)),
                h('td', { class: 'pk-col-1280 pk-break--any', 'data-label': 'Rechte', 'data-rights': true }, breakable(rights(sh))),
                h('td', { class: 'pk-col-800', 'data-label': 'Status', 'data-status-cell': true }, statusCell(sh)),
                h('td', { class: 'pk-table__num', 'data-label': 'Belegung', 'data-value': String(used).padStart(16, '0') },
                    h('span', {}, fmt.bytes(used) + (quota > 0 ? ' von ' + fmt.bytes(quota) : '')),
                    quota > 0 ? usageBar(used / quota * 100, `${Math.round(used / quota * 100)} % des Kontingents`) : null),
                h('td', { class: 'pk-table__act' },
                    iconButton('clock', 'Vorgängerversionen von ' + name, 'Vorgängerversionen', { 'data-share-snapshots': name }),
                    iconButton('pencil', name + ' bearbeiten', 'Bearbeiten', { 'data-share-edit': name }),
                    iconButton('trash', name + ' löschen', 'Löschen', { 'data-share-delete': name }, true)));
        }

        function render() {
            show($('[data-loading]', page), false);
            show($('[data-load-error]', page), false);
            show($('[data-file-not-ready]', page), false);
            $$('[data-share-create]', page).forEach((b) => show(b, true));
            show($('[data-shares-empty]', page), shares.length === 0);
            show($('[data-shares-panel]', page), shares.length > 0);
            table.tBodies[0].replaceChildren(...shares.map(row));
            keep(table);
        }

        // the running jobs: the status cells only, so an open dialog and the rest of the page stay as they are
        async function loadJobs() {
            try {
                const list = (await api('/api/jobs')).items || [];
                const next = {};
                for (const j of list) if (j.share && (j.state === 'running' || j.state === 'queued')) next[j.share.toLowerCase()] ||= j;
                const finished = Object.keys(jobs).filter((k) => !next[k]);
                jobs = next;
                for (const tr of $$('tr[data-share]', table)) {
                    const sh = shares.find((s) => s.name === tr.dataset.share);
                    if (sh) $$('[data-status-cell]', tr).forEach((cell) => cell.replaceChildren(...statusCell(sh).filter(Boolean)));
                }
                if (finished.length && !pageBusy()) await load();
            } catch { /* the next round tries again */ }
            clearTimeout(jobTimer);
            if (Object.keys(jobs).length) jobTimer = setTimeout(loadJobs, 3000);
        }

        async function load() {
            try {
                shares = (await api('/api/shares')).items || [];
                render();
                loadJobs();
            } catch (e) {
                if (e.status === 409) {
                    show($('[data-loading]', page), false);
                    show($('[data-file-not-ready]', page), true);
                } else if (e.status !== 401) loadFailed(page, e);
            }
        }

        table.addEventListener('pk-filtered', (e) => show($('[data-shares-none]', page), e.detail.shown === 0 && shares.length > 0));

        // ---- the dialog: create and edit

        $('[data-weekdays]', form).replaceChildren(...WEEKDAYS.map(([d, l]) => h('label', { class: 'pk-check' },
            h('input', { type: 'checkbox', name: 'snapshots.weekdays', value: d }), h('span', {}, l))));
        const permissions = $('[data-permissions]', form);
        let rowIDs = 0;

        function permissionRow(p = { group: '', access: 'change' }) {
            const id = 'perm-' + ++rowIDs;
            const group = h('input', { class: 'pk-input pk-mono', id: id + '-g', name: 'perm.group', value: p.group, placeholder: 'MUSTER\\Buchhaltung',
                autocomplete: 'off', spellcheck: 'false', 'data-sid': p.sid || '', 'data-name': p.name || '' });
            const access = h('select', { class: 'pk-input', id: id + '-a', name: 'perm.access' },
                ...Object.entries(ACCESS).map(([v, l]) => h('option', { value: v, selected: v === p.access }, l)));
            const remove = iconButton('trash', 'Zeile ' + (p.group || 'ohne Gruppe') + ' entfernen', 'Entfernen', {}, true);
            const el = h('div', { class: 'pk-fieldrow', 'data-permission': true },
                h('div', { class: 'pk-field' }, h('label', { class: 'pk-label', for: id + '-g' }, 'Gruppe'), group, h('span', { class: 'pk-error', 'data-error': '', hidden: true })),
                h('div', { class: 'pk-field' }, h('label', { class: 'pk-label', for: id + '-a' }, 'Zugriff'), access),
                remove);
            remove.addEventListener('click', () => { el.remove(); dialog.dataset.dirty = '1'; numberRows(); });
            return el;
        }
        // the error slots follow the row number (the API counts only the rows with a group)
        function numberRows() {
            $$('[data-permission]', permissions).forEach((r, i) => {
                $('[data-error]', r).dataset.error = 'permissions.' + i;
                $('[name="perm.group"]', r).dataset.key = 'permissions.' + i;
            });
        }
        $('[data-permission-add]', form).addEventListener('click', () => {
            const r = permissionRow();
            permissions.append(r);
            numberRows();
            dialog.dataset.dirty = '1';
            $('input', r).focus();
        });

        function snapshotNote(estimate) {
            text($('[data-snapshot-note]', form), 'Vorgängerversionen brauchen etwa das Doppelte an Platz.'
                + (estimate > 0 ? ` Für diese Freigabe rechnet PK95 File mit etwa ${fmt.bytes(estimate)} zusätzlich.` : '')
                + ' Benutzer holen ältere Stände selbst zurück: Explorer → Eigenschaften → Vorgängerversionen.');
        }
        function setChecked(name, value) { form.elements[name].checked = !!value; }
        function setValue(name, value) {
            const c = form.elements[name];
            c.value = value ?? '';
            c.dispatchEvent(new Event('pk-sync'));
        }

        function openShare(sh) {
            editing = sh ? sh.name : null;
            form.reset();
            clearErrors(form);
            show($('[data-adopt]', form), false);
            const isNew = !sh;
            text($('#share-title', dialog), isNew ? 'Freigabe anlegen' : 'Freigabe ' + sh.name);
            text($('[data-share-submit]', form), isNew ? 'Anlegen' : 'Speichern');
            $$('[data-new-only]', form).forEach((el) => { el.hidden = !isNew; $$('input', el).forEach((c) => { c.disabled = !isNew; }); });
            $$('[data-edit-only]', form).forEach((el) => { el.hidden = isNew; $$('input', el).forEach((c) => { c.disabled = isNew; }); });
            $('[data-description]', form).classList.toggle('pk-form__wide', !isNew);
            const s = sh || { description: '', enabled: true, abe: true, permissions: [], fixed_permissions: [],
                recycle: { enabled: true, keep_days: 30, max_file_mb: 0, exclude: ['*.tmp', '~$*', '*.~*'] },
                snapshots: { enabled: true, schedule: { times: ['07:00', '12:00', '17:00'], weekdays: [1, 2, 3, 4, 5] }, keep: { recent: 12, daily: 14, weekly: 8 } },
                soft_quota: { size_bytes: 0, warn_percent: 90, lock_when_exceeded: false } };
            setValue('description', s.description || '');
            setChecked('enabled', s.enabled !== false);
            setChecked('abe', s.abe !== false);
            permissions.replaceChildren(...(s.permissions || []).map((p) => permissionRow({ group: p.name || p.sid, sid: p.sid, name: p.name, access: p.access })));
            numberRows();
            const fixed = $('[data-fixed-permissions]', form);
            fixed.replaceChildren(...(s.fixed_permissions || []).map((p) => h('li', {}, ico('lock'), h('span', {}, `${p.name || p.sid}: ${ACCESS[p.access] || p.access}`), h('span', {}, '(immer)'))));
            show(fixed, (s.fixed_permissions || []).length > 0);
            setChecked('recycle.enabled', s.recycle.enabled);
            setValue('recycle.keep_days', s.recycle.keep_days);
            setValue('recycle.max_file_mb', s.recycle.max_file_mb);
            setValue('recycle.exclude', (s.recycle.exclude || []).join(', '));
            setChecked('snapshots.enabled', s.snapshots.enabled);
            setValue('snapshots.times', (s.snapshots.schedule.times || []).join(', '));
            const days = (s.snapshots.schedule.weekdays || []).map(Number);
            $$('[name="snapshots.weekdays"]', form).forEach((c) => { c.checked = days.includes(Number(c.value)); });
            setValue('snapshots.keep.recent', s.snapshots.keep.recent);
            setValue('snapshots.keep.daily', s.snapshots.keep.daily);
            setValue('snapshots.keep.weekly', s.snapshots.keep.weekly);
            snapshotNote((s.snapshots && s.snapshots.estimate_bytes) || 0);
            const q = s.soft_quota || {};
            setValue('soft_quota.size_gb', q.size_bytes ? String(Math.round(q.size_bytes / GIB * 10) / 10).replace('.', ',') : '');
            setValue('soft_quota.warn_percent', q.warn_percent ?? 90);
            setChecked('soft_quota.lock_when_exceeded', q.lock_when_exceeded);
            delete dialog.dataset.dirty;
            dialog.showModal();
            (isNew ? form.elements.name : form.elements.description).focus();
        }

        const list = (value) => String(value || '').split(',').map((s) => s.trim()).filter(Boolean);
        function settingsBody() {
            const f = form.elements;
            const gb = String(f['soft_quota.size_gb'].value || '').trim().replace(',', '.');
            return { description: f.description.value, enabled: f.enabled.checked, abe: f.abe.checked,
                recycle: { enabled: f['recycle.enabled'].checked, keep_days: Number(f['recycle.keep_days'].value), max_file_mb: Number(f['recycle.max_file_mb'].value),
                    exclude: list(f['recycle.exclude'].value) },
                snapshots: { enabled: f['snapshots.enabled'].checked,
                    schedule: { times: list(f['snapshots.times'].value), weekdays: $$('[name="snapshots.weekdays"]:checked', form).map((c) => Number(c.value)) },
                    keep: { recent: Number(f['snapshots.keep.recent'].value), daily: Number(f['snapshots.keep.daily'].value), weekly: Number(f['snapshots.keep.weekly'].value) } },
                soft_quota: { size_bytes: gb === '' ? 0 : Math.round(parseFloat(gb) * GIB), warn_percent: Number(f['soft_quota.warn_percent'].value),
                    lock_when_exceeded: f['soft_quota.lock_when_exceeded'].checked } };
        }
        // a row shows the group's name; an unchanged row keeps its SID, a typed one goes as name ("MUSTER\Gruppe") or SID
        function permissionsBody() {
            return $$('[data-permission]', permissions).map((r) => {
                const input = $('[name="perm.group"]', r);
                const g = input.value.trim();
                const access = $('[name="perm.access"]', r).value;
                if (!g) return null;
                if (g.startsWith('S-1-')) return { sid: g, access };
                if (input.dataset.sid && g === input.dataset.name) return { sid: input.dataset.sid, access };
                return { name: g, access };
            }).filter(Boolean);
        }
        // the API's field names to the form's (and its row numbers of the rights, which skip empty rows)
        function mapField(k) {
            const m = /^permissions\.(\d+)\.(sid|name|access)$/.exec(k);
            if (m) {
                const rows = $$('[data-permission]', permissions);
                const filled = rows.filter((r) => $('[name="perm.group"]', r).value.trim());
                const at = rows.indexOf(filled[Number(m[1])]);
                return 'permissions.' + (at >= 0 ? at : m[1]);
            }
            return k.replace('soft_quota.size_bytes', 'soft_quota.size_gb').replace(/^snapshots\.schedule\./, 'snapshots.');
        }

        async function saveShare(button, adopt = false) {
            await busy(button, async () => {
                clearErrors(form);
                show($('[data-adopt]', form), false);
                try {
                    let msg;
                    if (editing === null) {
                        const b = { name: form.elements.name.value.trim(), ...settingsBody(), permissions: permissionsBody() };
                        if (adopt) b.adopt = true;
                        await api('/api/shares', { method: 'POST', body: b });
                        msg = `Freigabe ${b.name} angelegt.`;
                    } else {
                        const name = encodeURIComponent(editing);
                        await api(`/api/shares/${name}`, { method: 'PUT', body: settingsBody() });
                        const res = await api(`/api/shares/${name}/permissions`, { method: 'PUT',
                            body: { permissions: permissionsBody(), propagate: !!form.elements.propagate.checked } });
                        msg = res && res.job ? 'Gespeichert. Die Rechte werden im Hintergrund übertragen.' : 'Gespeichert.';
                    }
                    delete dialog.dataset.dirty;
                    dialog.close();
                    toast('success', msg);
                    await load();
                } catch (e) {
                    const fields = (e.status === 422 && e.data && e.data.fields) || {};
                    if (editing === null && /existiert bereits/.test(fields.name || '')) {
                        show($('[data-adopt]', form), true);
                        return;
                    }
                    fail(e, form, mapField);
                }
            });
        }
        form.addEventListener('submit', (e) => { e.preventDefault(); saveShare(e.submitter); });
        $('[data-adopt-save]', form).addEventListener('click', (e) => saveShare(e.currentTarget, true));

        // ---- delete

        function deleteData() {
            const all = delForm.elements.delete_data.checked;
            show($('[data-delete-confirm]', delForm), all);
            delForm.elements.confirm.disabled = !all;
            text($('[data-delete-submit]', delForm), all ? 'Mit allen Daten löschen' : 'Freigabe entfernen');
        }
        function openDelete(sh) {
            deleting = sh.name;
            delForm.reset();
            clearErrors(delForm);
            text($('#share-delete-title', del), `Freigabe ${sh.name} löschen?`);
            deleteData();
            delete del.dataset.dirty;
            del.showModal();
            $('.pk-dialog__foot [data-pk-close]', del).focus();
        }
        delForm.addEventListener('change', (e) => { if (e.target.name === 'delete_data') deleteData(); });
        delForm.addEventListener('submit', (e) => {
            e.preventDefault();
            const all = delForm.elements.delete_data.checked;
            clearErrors(delForm);
            if (all && delForm.elements.confirm.value.trim() !== deleting) {
                fieldError(delForm, 'confirm', 'Bitte den Namen der Freigabe genau eintippen.');
                delForm.elements.confirm.focus();
                return;
            }
            busy(e.submitter, async () => {
                try {
                    await api(`/api/shares/${encodeURIComponent(deleting)}${all ? '?delete_data=1' : ''}`, { method: 'DELETE' });
                    delete del.dataset.dirty;
                    del.close();
                    toast('success', `Freigabe ${deleting} gelöscht.`);
                    await load();
                } catch (x) { fail(x, delForm); }
            });
        });

        // ---- earlier versions

        const KEPT = { recent: 'letzte', daily: 'täglich', weekly: 'wöchentlich' };
        async function loadSnapshots() {
            const err = $('[data-snapshots-error]', snapDialog);
            try {
                const res = await api(`/api/shares/${encodeURIComponent(snapshotsFor)}/snapshots`);
                const host = res.backend === 'zfs-host';
                const items = res.items || [];
                show($('[data-snapshots-loading]', snapDialog), false);
                show(err, false);
                show($('[data-snapshot-now]', snapDialog), !host);
                show($('[data-snapshot-host]', snapDialog), host);
                show($('[data-snapshots-empty]', snapDialog), items.length === 0);
                show($('[data-snapshots-wrap]', snapDialog), items.length > 0);
                $('#snapshots tbody', snapDialog).replaceChildren(...items.map((s) => h('tr', { 'data-snapshot': s.id },
                    h('td', { class: 'pk-nowrap' }, fmt.when(s.created_at), s.manual ? [' ', h('span', { class: 'pk-tag' }, 'von Hand')] : null,
                        h('small', { class: 'pk-alt-800' }, fmt.int(s.files) + ' Dateien')),
                    h('td', { class: 'pk-table__num pk-col-800', 'data-label': 'Dateien' }, fmt.int(s.files)),
                    h('td', { class: 'pk-table__num pk-nowrap', 'data-label': 'Eigener Platz' }, fmt.bytes(s.unique_bytes || 0)),
                    h('td', { 'data-label': 'Behalten als' }, (s.kept_by || []).map((k) => KEPT[k] || k).join(', ') || '–'),
                    h('td', { class: 'pk-table__act' }, host ? null : iconButton('trash', 'Vorgängerversion vom ' + fmt.when(s.created_at) + ' löschen', 'Löschen',
                        { 'data-snapshot-delete': s.id, 'data-when': fmt.when(s.created_at) }, true)))));
            } catch (e) {
                show($('[data-snapshots-loading]', snapDialog), false);
                text($('div', err), e.message);
                show(err, true);
            }
        }
        function openSnapshots(sh) {
            snapshotsFor = sh.name;
            text($('#snapshots-title', snapDialog), 'Vorgängerversionen von ' + sh.name);
            show($('[data-snapshots-loading]', snapDialog), true);
            show($('[data-snapshots-wrap]', snapDialog), false);
            show($('[data-snapshots-empty]', snapDialog), false);
            const job = jobs[sh.name.toLowerCase()];
            show($('[data-snapshot-job]', snapDialog), !!job && job.kind === 'snapshot');
            snapDialog.showModal();
            loadSnapshots();
        }
        async function watchJob(id) {
            for (let i = 0; i < 1800; i++) {
                await new Promise((r) => setTimeout(r, 2000));
                let job;
                try { job = await api(`/api/jobs/${id}`); } catch { continue; }
                if (job.state === 'done' || job.state === 'failed') return job;
            }
            return null;
        }
        $('[data-snapshot-now]', snapDialog).addEventListener('click', (e) => busy(e.currentTarget, async () => {
            const name = snapshotsFor;
            try {
                const res = await api(`/api/shares/${encodeURIComponent(name)}/snapshots`, { method: 'POST' });
                show($('[data-snapshot-job]', snapDialog), true);
                toast('success', 'Die Vorgängerversion wird angelegt.');
                loadJobs();
                const job = res && res.job ? await watchJob(res.job.id) : null;
                if (snapshotsFor === name) show($('[data-snapshot-job]', snapDialog), false);
                if (job && job.state === 'failed') toast('error', job.error || 'Die Vorgängerversion ließ sich nicht anlegen.');
                if (snapDialog.open && snapshotsFor === name) loadSnapshots();
            } catch (x) { fail(x); }
        }));
        snapDialog.addEventListener('click', async (e) => {
            const b = e.target.closest('[data-snapshot-delete]');
            if (!b) return;
            const yes = await ui().confirm({ title: `Vorgängerversion vom ${b.dataset.when} löschen?`, button: 'Löschen',
                text: `Der Stand vom ${b.dataset.when} der Freigabe ${snapshotsFor} wird gelöscht. Das lässt sich nicht rückgängig machen.` });
            if (!yes) return;
            try {
                await api(`/api/shares/${encodeURIComponent(snapshotsFor)}/snapshots/${encodeURIComponent(b.dataset.snapshotDelete)}`, { method: 'DELETE' });
                toast('success', 'Die Vorgängerversion wird gelöscht.');
                setTimeout(loadSnapshots, 1500);
            } catch (x) { fail(x); }
        });

        page.addEventListener('click', (e) => {
            const hit = (sel) => e.target.closest(sel);
            const find = (name) => shares.find((s) => s.name === name);
            let el;
            if ((el = hit('[data-share-create]'))) openShare(null);
            else if ((el = hit('[data-share-edit]')) && find(el.dataset.shareEdit)) openShare(find(el.dataset.shareEdit));
            else if ((el = hit('[data-share-delete]')) && find(el.dataset.shareDelete)) openDelete(find(el.dataset.shareDelete));
            else if ((el = hit('[data-share-snapshots]')) && find(el.dataset.shareSnapshots)) openSnapshots(find(el.dataset.shareSnapshots));
        });

        return { load };
    }

    // ------------------------------------------------------------------ Sitzungen

    function sessionsPage(page) {
        let sessions = [];
        let shareNames = null;
        const sessionsTable = $('#sessions', page);
        const filesTable = $('#open-files', page);
        const select = $('[data-files-share]', page);
        const MODES = { read: 'Lesen', write: 'Schreiben' };
        const share = () => new URL(location.href).searchParams.get('freigabe') || '';

        const machine = (s) => {
            const proto = String(s.protocol || '').replace(/_/g, '.');
            return [s.machine || '', proto, s.encrypted ? 'verschlüsselt' : s.signed ? 'signiert' : ''].filter(Boolean).join(' · ');
        };

        function sessionRow(s) {
            const user = s.user || '–';
            const host = s.hostname || s.machine || '–';
            const names = (s.shares || []).join(', ') || '–';
            return h('tr', { 'data-session': s.id },
                h('td', { class: 'pk-break' }, user,
                    h('small', { class: 'pk-alt-800' }, host),
                    h('small', { class: 'pk-alt-1280' }, names)),
                h('td', { class: 'pk-col-800 pk-break', 'data-label': 'Rechner' }, host, h('small', { class: 'pk-mono' }, machine(s))),
                h('td', { class: 'pk-col-1280 pk-break', 'data-label': 'Freigaben' }, names),
                h('td', { class: 'pk-nowrap', 'data-label': 'Verbunden seit', 'data-value': String(s.connected_at || 0).padStart(15, '0') }, fmt.when(s.connected_at)),
                h('td', { class: 'pk-table__num', 'data-label': 'Offene Dateien', 'data-value': String(s.open_files || 0).padStart(8, '0') }, fmt.int(s.open_files)),
                h('td', { class: 'pk-table__act' }, iconButton('x', `Sitzung von ${user} trennen`, 'Sitzung trennen',
                    { 'data-disconnect': s.id, 'data-user': user, 'data-host': host }, true)));
        }

        function fileRow(f) {
            return h('tr', {},
                h('td', { class: 'pk-break--any', 'data-value': (f.share + '/' + f.path).toLowerCase() },
                    h('span', { class: 'pk-mono' }, f.path), h('small', {}, f.share), h('small', { class: 'pk-alt-800' }, f.user)),
                h('td', { class: 'pk-col-800 pk-break', 'data-label': 'Benutzer' }, f.user),
                h('td', { 'data-label': 'Zugriff' }, MODES[f.mode] || f.mode),
                h('td', { class: 'pk-nowrap', 'data-label': 'Geöffnet', 'data-value': String(f.opened_at || 0).padStart(15, '0') }, fmt.when(f.opened_at)));
        }

        async function loadFiles() {
            const err = $('[data-files-error]', page);
            try {
                const items = (await api('/api/open-files' + (share() ? '?share=' + encodeURIComponent(share()) : ''))).items || [];
                show(err, false);
                show($('[data-files-empty]', page), items.length === 0);
                show($('[data-files-wrap]', page), items.length > 0);
                filesTable.tBodies[0].replaceChildren(...items.map(fileRow));
                keep(filesTable);
            } catch (e) {
                if (e.status === 401) return;
                text($('div', err), e.message);
                show(err, true);
            }
        }

        async function load() {
            try {
                sessions = (await api('/api/sessions')).items || [];
                if (!shareNames) {
                    shareNames = ((await api('/api/shares')).items || []).map((s) => s.name);
                    select.replaceChildren(new Option('Alle Freigaben', ''), ...shareNames.map((n) => new Option(n, n)));
                    select.value = shareNames.includes(share()) ? share() : '';
                    select.dispatchEvent(new Event('pk-sync'));
                }
                show($('[data-loading]', page), false);
                show($('[data-load-error]', page), false);
                show($('[data-file-not-ready]', page), false);
                show($('[data-sessions-panel]', page), true);
                show($('[data-files-panel]', page), true);
                show($('[data-sessions-empty]', page), sessions.length === 0);
                show($('[data-sessions-wrap]', page), sessions.length > 0);
                sessionsTable.tBodies[0].replaceChildren(...sessions.map(sessionRow));
                keep(sessionsTable);
                await loadFiles();
            } catch (e) {
                if (e.status === 409) {
                    show($('[data-loading]', page), false);
                    show($('[data-file-not-ready]', page), true);
                } else if (e.status !== 401) loadFailed(page, e);
            }
        }

        // the filter of the open files is part of the address (?freigabe=…), so a filtered page can be shared
        select.addEventListener('change', () => {
            const u = new URL(location.href);
            if (select.value) u.searchParams.set('freigabe', select.value); else u.searchParams.delete('freigabe');
            history.replaceState(null, '', u);
            loadFiles();
        });

        page.addEventListener('click', async (e) => {
            const b = e.target.closest('[data-disconnect]');
            if (!b) return;
            const yes = await ui().confirm({ title: `Sitzung von ${b.dataset.user} (${b.dataset.host}) trennen?`, button: 'Sitzung trennen',
                text: `Die Verbindung von ${b.dataset.user} wird getrennt. Offene Dateien dieses Rechners werden ohne Speichern geschlossen; Windows verbindet beim nächsten Zugriff neu.` });
            if (!yes) return;
            try {
                await api(`/api/sessions/${encodeURIComponent(b.dataset.disconnect)}`, { method: 'DELETE' });
                toast('success', `Sitzung von ${b.dataset.user} getrennt.`);
            } catch (x) { fail(x); }
            await load();
        });

        return { load };
    }

    // ------------------------------------------------------------------ passkeys (web.py register_passkeys)

    const b64 = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(s.length / 4) * 4, '=')), (c) => c.charCodeAt(0)).buffer;
    const enc = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
    const webauthn = () => window.isSecureContext && typeof window.PublicKeyCredential === 'function';
    const aborted = (e) => ['NotAllowedError', 'AbortError'].includes(e?.name);

    async function createCredential(o) {
        const c = await navigator.credentials.create({ publicKey: { ...o, challenge: b64(o.challenge), user: { ...o.user, id: b64(o.user.id) },
            excludeCredentials: (o.excludeCredentials || []).map((x) => ({ ...x, id: b64(x.id) })) } });
        return { id: c.id, rawId: enc(c.rawId), type: c.type, authenticatorAttachment: c.authenticatorAttachment || undefined,
            clientExtensionResults: c.getClientExtensionResults(),
            response: { attestationObject: enc(c.response.attestationObject), clientDataJSON: enc(c.response.clientDataJSON),
                transports: c.response.getTransports ? c.response.getTransports() : undefined } };
    }

    async function getCredential(o) {
        const allow = (o.allowCredentials || []).map((x) => ({ ...x, id: b64(x.id) }));
        const c = await navigator.credentials.get({ publicKey: { ...o, challenge: b64(o.challenge), allowCredentials: allow.length ? allow : undefined } });
        return { id: c.id, rawId: enc(c.rawId), type: c.type, authenticatorAttachment: c.authenticatorAttachment || undefined,
            clientExtensionResults: c.getClientExtensionResults(),
            response: { authenticatorData: enc(c.response.authenticatorData), clientDataJSON: enc(c.response.clientDataJSON),
                signature: enc(c.response.signature), userHandle: c.response.userHandle ? enc(c.response.userHandle) : undefined } };
    }

    function explain(e, fallback) {
        if (e?.name === 'InvalidStateError') return 'Auf diesem Gerät gibt es schon einen Passkey für dein Konto.';
        if (e instanceof ApiError) {
            if (e.status === 403 && e.message) return e.message;
            if (e.status === 401 || e.status === 403) return 'Die Sitzung ist abgelaufen. Bitte lade die Seite neu.';
            if (e.status === 429) return 'Zu viele Versuche. Bitte warte einen Moment.';
            if (e.status === 422) return e.message || fallback;
            if (e.status === 0) return e.message;
            return 'Die App hat nicht richtig geantwortet. Bitte versuche es noch einmal.';
        }
        return 'Das hat nicht geklappt. Bitte versuche es noch einmal.';
    }
    function showError(el, msg) {
        el.textContent = msg;
        el.hidden = !msg;
    }

    // the login page: "Mit Passkey anmelden" only when the app offers passkeys
    async function passkeyLogin(box) {
        if (!webauthn()) return;
        try { await api('/login/passkey/options'); } catch { return; }
        box.hidden = false;
        const err = $('[data-passkey-error]', box);
        $('[data-passkey-signin]', box).addEventListener('click', (e) => busy(e.currentTarget, async () => {
            showError(err, '');
            try {
                const { options } = await api('/login/passkey/options');
                const credential = await getCredential(options);
                const { redirect } = await api('/login/passkey', { method: 'POST', body: { credential, remember: !!$('#remember_me')?.checked } });
                location.assign(redirect || '/');
            } catch (x) {
                if (!aborted(x)) showError(err, explain(x, 'Dieser Passkey gilt hier nicht (mehr). Melde dich mit deinem Passwort an und lege ihn neu an.'));
            }
        }));
    }

    const when = (s) => (s ? new Date(s * 1000).toLocaleString('de-DE', { day: '2-digit', month: '2-digit', year: 'numeric', hour: '2-digit', minute: '2-digit' }) : '');

    // the passkeys page: list, add (after the password when the app asks for it), remove
    function passkeyPage(box) {
        const list = $('[data-passkey-list]', box);
        const body = $('[data-passkeys-body]', box);
        const err = $('[data-passkey-error]', box);
        const add = $('[data-passkey-add]', box);
        const confirmForm = $('[data-passkey-confirm]', box);
        const hint = $('[data-passkey-hint]', box);
        let reason = !window.isSecureContext ? 'Passkeys brauchen eine Adresse mit HTTPS. Öffne die App über ihre Domain.'
            : !webauthn() ? 'Dieser Browser unterstützt keine Passkeys.' : '';
        let available = true;
        let pending = null;

        const render = (items) => {
            $('[data-passkeys-loading]', box).hidden = true;
            list.replaceChildren(...items.map((p) => {
                const remove = iconButton('trash', 'Passkey ' + p.name + ' entfernen', 'Entfernen', {}, true);
                remove.addEventListener('click', () => removeKey(p, remove));
                return h('li', { 'data-passkey': p.id }, ico('key'), h('div', {}, h('b', {}, p.name), h('small', {},
                    [p.authenticator, p.created_at ? 'angelegt ' + when(p.created_at) : '', p.last_used_at ? 'zuletzt benutzt ' + when(p.last_used_at) : 'noch nicht benutzt'].filter(Boolean).join(' · '))), remove);
            }));
            list.hidden = items.length === 0;
            body.hidden = false;
            $('[data-passkey-empty]', box).hidden = items.length > 0 || !available || !!reason;
            hint.hidden = !reason;
            hint.firstElementChild.textContent = reason;
            add.hidden = !available || !!reason || !!pending;
        };
        const load = async () => {
            try {
                render(await api('/account/passkeys'));
            } catch (e) {
                if (e instanceof ApiError && e.status === 404) {
                    available = false;
                    reason = e.message || 'Passkeys sind hier nicht eingerichtet: Die App braucht dafür ihre Adresse mit HTTPS (PK95_UI_URL).';
                } else showError(err, explain(e, ''));
                render([]);
            }
        };
        const run = async (fn, button) => busy(button, async () => {
            showError(err, '');
            try {
                const msg = await fn();
                await load();
                toast('success', msg);
            } catch (e) {
                if (e instanceof ApiError && e.status === 423) {
                    pending = fn;
                    add.hidden = true;
                    confirmForm.hidden = false;
                    confirmForm.elements.password.focus();
                } else if (!aborted(e)) showError(err, explain(e, 'Der Passkey ließ sich nicht anlegen. Bitte versuche es noch einmal.'));
            }
        });
        const removeKey = async (p, button) => {
            const yes = await ui().confirm({ title: 'Passkey „' + p.name + '“ entfernen?', button: 'Entfernen',
                text: 'Mit „' + p.name + '“ kannst du dich danach nicht mehr anmelden. Den Eintrag auf deinem Gerät löschst du dort selbst.' });
            if (yes) run(async () => { await api('/account/passkeys/' + encodeURIComponent(p.id), { method: 'DELETE' }); return 'Passkey entfernt.'; }, button);
        };
        add.addEventListener('submit', (e) => {
            e.preventDefault();
            const name = add.elements.name.value.trim();
            if (name === '') { showError(err, 'Bitte gib dem Passkey einen Namen.'); return; }
            run(async () => {
                const { options } = await api('/account/passkeys/options');
                const credential = await createCredential(options);
                await api('/account/passkeys', { method: 'POST', body: { name, credential } });
                add.reset();
                saved(add);
                return 'Passkey hinzugefügt. Du kannst dich ab jetzt damit anmelden.';
            }, e.submitter);
        });
        const closeConfirm = () => {
            confirmForm.reset();
            saved(confirmForm);
            confirmForm.hidden = true;
            pending = null;
            add.hidden = !available || !!reason;
        };
        confirmForm.addEventListener('submit', (e) => {
            e.preventDefault();
            busy(e.submitter, async () => {
                showError(err, '');
                try {
                    await api('/account/confirm', { method: 'POST', body: { password: confirmForm.elements.password.value } });
                } catch (x) { showError(err, explain(x, 'Das Passwort ist falsch.')); return; }
                const fn = pending;
                closeConfirm();
                await run(fn, null);
            });
        });
        $('[data-passkey-cancel]', box).addEventListener('click', () => { closeConfirm(); showError(err, ''); });
        load();
    }

    // ------------------------------------------------------------------ start

    const PAGES = { server: serverPage, shares: sharesPage, sessions: sessionsPage };
    const page = $('[data-page]');
    if (page && PAGES[page.dataset.page]) {
        current = PAGES[page.dataset.page](page);
        current.load().then(() => scheduleRefresh(current.next?.()));
    }
    $$('[data-passkey-login]').forEach(passkeyLogin);
    $$('[data-passkeys]').forEach(passkeyPage);
})();
