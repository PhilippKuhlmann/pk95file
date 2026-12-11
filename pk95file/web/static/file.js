// PK95 File – the pages of the standalone web interface. They follow Core's File pages
// (resources/views/modules/file/*) and talk to the app's own API with the session (pk95.api sends the CSRF token).

const fmt = {
    // Core: Format::bytes (1024-based, one decimal from MB, German separators)
    bytes(value) {
        if (typeof value !== 'number' || !isFinite(value)) return '—';
        let n = value;
        for (const unit of ['B', 'KB', 'MB', 'GB', 'TB', 'PB']) {
            if (n < 1024 || unit === 'PB') {
                const digits = unit === 'B' || unit === 'KB' ? 0 : 1;
                return n.toLocaleString('de-DE', { minimumFractionDigits: digits, maximumFractionDigits: digits }) + ' ' + unit;
            }
            n /= 1024;
        }
        return '—';
    },
    // Core: Server::when (d.m.Y, H:i)
    when(ms) {
        if (!ms) return '–';
        const d = new Date(ms);
        const p = (x) => String(x).padStart(2, '0');
        return `${p(d.getDate())}.${p(d.getMonth() + 1)}.${d.getFullYear()}, ${p(d.getHours())}:${p(d.getMinutes())}`;
    },
    int(n) { return (Number(n) || 0).toLocaleString('de-DE'); },
};

const SERVICE_STATES = { running: 'läuft', starting: 'startet', restarting: 'startet neu', backup: 'angehalten (Sicherung)', stopped: 'gestoppt' };
const ACCESS = { read: 'Lesen', change: 'Ändern', full: 'Vollzugriff' };
const STATUS = {
    ok: ['In Ordnung', 'green'], soft_quota_warning: ['Kontingent fast voll', 'amber'],
    soft_quota_exceeded: ['Kontingent überschritten', 'rose'], locked: ['Schreibgeschützt', 'rose'], disabled: ['Deaktiviert', 'gray'],
};
const TONES = {
    green: 'bg-green-100 text-green-800 dark:bg-green-900/60 dark:text-green-100',
    amber: 'bg-amber-100 text-amber-900 dark:bg-amber-900/60 dark:text-amber-100',
    rose: 'bg-rose-100 text-rose-800 dark:bg-rose-900/60 dark:text-rose-100',
    gray: 'bg-gray-100 text-gray-700 dark:bg-gray-700 dark:text-gray-200',
};
const WEEKDAYS = [[1, 'Mo'], [2, 'Di'], [3, 'Mi'], [4, 'Do'], [5, 'Fr'], [6, 'Sa'], [7, 'So']];
const GIB = 1024 ** 3;

// field errors of a 422 answer: {"fields": {"recycle.keep_days": "…"}}
function fieldErrors(err) { return (err && err.data && err.data.fields) || {}; }

document.addEventListener('alpine:init', () => {
    Alpine.data('fileServer', () => ({
        fmt, SERVICE_STATES,
        loaded: false, loadError: '', setup: null, status: null, dashboard: null, settings: null,
        settingsErrors: {}, settingsNotice: '', saving: false,
        form: { hostname: 'files', ip_mode: 'managed', ip: '', realm: '', workgroup: '', dc_hostname: '', dc_ip: '',
                join: 'odj', odj: '', join_user: '', join_password: '', allow_system_disk: false },
        errors: {}, ipCheck: null, starting: false,
        rejoinOpen: false, rejoin: { join: 'odj', odj: '', join_user: '', join_password: '' }, rejoinErrors: {},
        timer: null,

        get state() { return this.setup ? this.setup.state : ''; },
        get server() { return (this.setup && this.setup.server) || (this.status && this.status.server) || null; },
        get storage() { return (this.setup && this.setup.storage) || {}; },
        get defaults() { return (this.setup && this.setup.defaults) || {}; },
        get existingIps() { return (this.defaults.host_ips || []).filter((ip) => ip !== this.form.dc_ip); },
        get fqdn() { return (this.form.hostname || 'files') + '.' + (this.form.realm || '<Domäne>'); },
        get sub() {
            if (this.state === 'ready' && this.server) return `${this.server.fqdn || ''} · ${this.server.ip || (this.status?.ip?.address || '')}`;
            if (this.state === 'joining') return 'Tritt der Domäne bei …';
            return 'Noch nicht eingerichtet';
        },
        get bar() {
            const s = (this.dashboard && this.dashboard.storage) || {};
            const total = Math.max(1, s.total_bytes || 0);
            const free = s.free_bytes || 0;
            const parts = [['share_bytes', 'Freigaben', 'bg-cerulean-500'], ['snapshot_bytes', 'Vorgängerversionen', 'bg-violet-500'], ['recycle_bytes', 'Papierkorb', 'bg-amber-400']];
            let known = 0;
            const segments = parts.map(([key, label, cls]) => { const b = Math.max(0, s[key] || 0); known += b; return { key, label, cls, bytes: b, percent: b / total * 100 }; });
            const other = Math.max(0, total - free - known);
            segments.push({ key: 'other', label: 'Sonstiges', cls: 'bg-gray-400 dark:bg-gray-500', bytes: other, percent: other / total * 100 });
            const freePercent = s.free_percent ?? Math.round(free / total * 100);
            const disk = ((this.dashboard && this.dashboard.warnings) || []).find((w) => w.code === 'disk');
            const st = this.settings || {};
            const tone = disk ? (disk.level === 'critical' ? 'bad' : 'warn')
                : freePercent < (st.disk_critical_percent ?? 10) ? 'bad' : freePercent < (st.disk_warn_percent ?? 20) ? 'warn' : 'ok';
            const freeCls = { ok: 'bg-gray-100 dark:bg-gray-700', warn: 'bg-amber-200 dark:bg-amber-900/60', bad: 'bg-rose-200 dark:bg-rose-900/60' }[tone];
            segments.push({ key: 'free', label: 'Frei', cls: freeCls, bytes: free, percent: free / total * 100 });
            const freeText = { ok: 'text-gray-700 dark:text-gray-300', warn: 'text-amber-800 dark:text-amber-300', bad: 'text-rose-700 dark:text-rose-300' }[tone];
            return { segments, tone, freePercent, freeText, storage: s };
        },

        async init() { await this.load(); this.form.hostname = (this.defaults.hostname || 'files'); this.form.ip = this.defaults.ip || ''; this.schedule(); },
        schedule() { clearTimeout(this.timer); this.timer = setTimeout(async () => { await this.load(); this.schedule(); }, this.state === 'joining' ? 2000 : 30000); },
        async load() {
            try {
                this.setup = await pk95.api('/api/setup');
                if (this.state === 'ready') {
                    const [status, dashboard] = await Promise.all([pk95.api('/api/status'), pk95.api('/api/dashboard')]);
                    this.status = status; this.dashboard = dashboard;
                    if (!this.settings) this.settings = await pk95.api('/api/settings');
                }
                this.loadError = '';
            } catch (e) { this.loadError = e.message; }
            this.loaded = true;
        },
        modeChanged() {
            this.ipCheck = null;
            this.form.ip = this.form.ip_mode === 'managed' ? (this.defaults.ip || '') : (this.existingIps[0] || '');
        },
        async checkIp() {
            this.errors.ip = '';
            if (!this.form.ip.trim()) { this.errors.ip = 'Bitte eine IP-Adresse angeben.'; return; }
            try {
                this.ipCheck = await pk95.api(`/api/setup/ip-check?ip=${encodeURIComponent(this.form.ip.trim())}&mode=${this.form.ip_mode}`);
            } catch (e) { pk95.notice('error', e.message); }
        },
        joinBody(src) {
            return src.join === 'odj' ? { odj: src.odj.trim() } : { join_user: src.join_user.trim(), join_password: src.join_password };
        },
        async startSetup() {
            this.errors = {}; this.starting = true;
            const f = this.form;
            const body = { hostname: f.hostname.trim().toLowerCase(), ip: f.ip.trim(), ip_mode: f.ip_mode, realm: f.realm.trim().toLowerCase(),
                           workgroup: f.workgroup.trim().toUpperCase(), dc: { hostname: f.dc_hostname.trim().toLowerCase(), ip: f.dc_ip.trim() },
                           allow_system_disk: f.allow_system_disk, ...this.joinBody(f) };
            try {
                await pk95.api('/api/setup', { method: 'POST', body });
                f.odj = ''; f.join_password = '';  // secrets leave the form as soon as they are sent
                await this.load(); this.schedule();
            } catch (e) {
                this.errors = fieldErrors(e);
                if (!Object.keys(this.errors).length) pk95.notice('error', e.message);
            }
            this.starting = false;
        },
        async sendRejoin() {
            this.rejoinErrors = {};
            try {
                await pk95.api('/api/join', { method: 'POST', body: this.joinBody(this.rejoin) });
                this.rejoin.odj = ''; this.rejoin.join_password = ''; this.rejoinOpen = false;
                pk95.notice('success', 'Der Dateiserver tritt neu bei.');
                await this.load(); this.schedule();
            } catch (e) {
                this.rejoinErrors = fieldErrors(e);
                if (!Object.keys(this.rejoinErrors).length) pk95.notice('error', e.message);
            }
        },
        async saveSettings() {
            this.saving = true; this.settingsErrors = {};
            const body = {};
            for (const k of ['scan_interval_minutes', 'disk_warn_percent', 'disk_critical_percent', 'snapshot_min_free_percent']) body[k] = Number(this.settings[k]);
            for (const k of ['smb_encryption', 'min_protocol', 'macos']) body[k] = this.settings[k];
            try {
                const res = await pk95.api('/api/settings', { method: 'PUT', body });
                this.settingsNotice = res.notice || '';
                delete res.notice; this.settings = res;
                pk95.notice('success', 'Gespeichert.');
            } catch (e) {
                this.settingsErrors = fieldErrors(e);
                if (!Object.keys(this.settingsErrors).length) pk95.notice('error', e.message);
            }
            this.saving = false;
        },
    }));

    Alpine.data('fileShares', () => ({
        fmt, ACCESS, STATUS, TONES, WEEKDAYS,
        loaded: false, notReady: false, loadError: '', shares: [],
        editing: null, form: null, errors: {}, offerAdopt: false, fixed: [], estimate: 0, saving: false,
        deleting: null, deleteData: false, deleteConfirm: '', deleteError: '',
        snapshotsFor: null, snapshots: null, snapshotsError: '',

        async init() { await this.load(); },
        async load() {
            try { this.shares = (await pk95.api('/api/shares')).items || []; this.notReady = false; this.loadError = ''; }
            catch (e) { if (e.status === 409) this.notReady = true; else this.loadError = e.message; }
            this.loaded = true;
        },
        row(sh) {
            const [label, tone] = STATUS[sh.status || 'ok'] || [sh.status || '', 'gray'];
            const used = (sh.usage && sh.usage.bytes) || 0;
            const quota = (sh.soft_quota && sh.soft_quota.size_bytes) || 0;
            const unresolved = (sh.permissions || []).filter((p) => p.unresolved).length;
            const rights = (sh.permissions || []).map((p) => {
                let n = p.name || p.sid; n = n.includes('\\') ? n.slice(n.lastIndexOf('\\') + 1) : n;
                return `${n}: ${ACCESS[p.access] || p.access}`;
            }).join(', ') || 'Nur Administratoren';
            return { label, tone, used, quota, rights, unresolved,
                     pct: quota > 0 ? Math.min(100, Math.round(used / quota * 100)) : null,
                     barTone: tone === 'rose' ? 'bg-rose-500' : tone === 'amber' ? 'bg-amber-500' : 'bg-cerulean-500',
                     unresolvedText: unresolved === 1 ? 'Ein Recht gehört zu einer gelöschten Gruppe.' : `${unresolved} Rechte gehören zu gelöschten Gruppen.` };
        },
        blankForm() {
            return { name: '', description: '', enabled: true, abe: true, permissions: [], propagate: false,
                     recycle: { enabled: true, keep_days: 30, max_file_mb: 0, exclude: '*.tmp, ~$*, *.~*' },
                     snapshots: { enabled: true, times: '07:00, 12:00, 17:00', weekdays: [1, 2, 3, 4, 5], keep: { recent: 12, daily: 14, weekly: 8 } },
                     soft_quota: { size_gb: '', warn_percent: 90, lock_when_exceeded: false } };
        },
        create() { this.form = this.blankForm(); this.errors = {}; this.offerAdopt = false; this.fixed = []; this.estimate = 0; this.editing = 'new'; },
        edit(sh) {
            const f = this.blankForm();
            Object.assign(f, { name: sh.name, description: sh.description || '', enabled: sh.enabled, abe: sh.abe,
                permissions: (sh.permissions || []).map((p) => ({ group: p.name || p.sid, sid: p.sid, name: p.name, access: p.access })) });
            f.recycle = { ...sh.recycle, exclude: (sh.recycle.exclude || []).join(', ') };
            f.snapshots = { enabled: sh.snapshots.enabled, times: (sh.snapshots.schedule.times || []).join(', '),
                            weekdays: [...(sh.snapshots.schedule.weekdays || [])], keep: { ...sh.snapshots.keep } };
            const q = sh.soft_quota || {};
            f.soft_quota = { size_gb: q.size_bytes ? String(Math.round(q.size_bytes / GIB * 10) / 10).replace('.', ',') : '',
                             warn_percent: q.warn_percent ?? 90, lock_when_exceeded: !!q.lock_when_exceeded };
            this.form = f; this.errors = {}; this.offerAdopt = false;
            this.fixed = sh.fixed_permissions || []; this.estimate = (sh.snapshots && sh.snapshots.estimate_bytes) || 0;
            this.editing = sh.name;
        },
        list(text) { return String(text || '').split(',').map((s) => s.trim()).filter(Boolean); },
        settingsBody() {
            const f = this.form;
            const gb = String(f.soft_quota.size_gb || '').trim().replace(',', '.');
            return { description: f.description, enabled: f.enabled, abe: f.abe,
                recycle: { enabled: f.recycle.enabled, keep_days: Number(f.recycle.keep_days), max_file_mb: Number(f.recycle.max_file_mb), exclude: this.list(f.recycle.exclude) },
                snapshots: { enabled: f.snapshots.enabled, schedule: { times: this.list(f.snapshots.times), weekdays: f.snapshots.weekdays.map(Number) },
                             keep: { recent: Number(f.snapshots.keep.recent), daily: Number(f.snapshots.keep.daily), weekly: Number(f.snapshots.keep.weekly) } },
                soft_quota: { size_bytes: gb === '' ? 0 : Math.round(parseFloat(gb) * GIB), warn_percent: Number(f.soft_quota.warn_percent),
                              lock_when_exceeded: f.soft_quota.lock_when_exceeded } };
        },
        permissionsBody() {
            // a row shows the group's name; unchanged rows keep their SID, typed ones go as name ("MUSTER\Gruppe") or SID
            return this.form.permissions.filter((p) => String(p.group || '').trim()).map((p) => {
                const g = String(p.group).trim();
                if (g.startsWith('S-1-')) return { sid: g, access: p.access };
                if (p.sid && g === p.name) return { sid: p.sid, access: p.access };
                return { name: g, access: p.access };
            });
        },
        mapErrors(err) {
            const fields = fieldErrors(err);
            const out = {};
            for (const [k, v] of Object.entries(fields)) out[k.replace('soft_quota.size_bytes', 'soft_quota.size_gb').replace(/^snapshots\.schedule\./, 'snapshots.')] = v;
            return out;
        },
        async save(adopt = false) {
            this.saving = true; this.errors = {};
            try {
                if (this.editing === 'new') {
                    const body = { name: this.form.name.trim(), ...this.settingsBody(), permissions: this.permissionsBody() };
                    if (adopt) body.adopt = true;
                    await pk95.api('/api/shares', { method: 'POST', body });
                    pk95.notice('success', `Freigabe ${body.name} angelegt.`);
                } else {
                    const name = encodeURIComponent(this.editing);
                    await pk95.api(`/api/shares/${name}`, { method: 'PUT', body: this.settingsBody() });
                    const res = await pk95.api(`/api/shares/${name}/permissions`, { method: 'PUT', body: { permissions: this.permissionsBody(), propagate: this.form.propagate } });
                    pk95.notice('success', res && res.job ? 'Gespeichert. Die Rechte werden im Hintergrund übertragen.' : 'Gespeichert.');
                }
                this.editing = null; await this.load();
            } catch (e) {
                this.errors = this.mapErrors(e);
                this.offerAdopt = this.editing === 'new' && /existiert bereits/.test(this.errors.name || '');
                if (!Object.keys(this.errors).length) pk95.notice('error', e.message);
            }
            this.saving = false;
        },
        confirmDelete(sh) { this.deleting = sh.name; this.deleteData = false; this.deleteConfirm = ''; this.deleteError = ''; },
        async deleteShare() {
            if (this.deleteData && this.deleteConfirm.trim() !== this.deleting) { this.deleteError = 'Bitte den Namen der Freigabe genau eintippen.'; return; }
            try {
                await pk95.api(`/api/shares/${encodeURIComponent(this.deleting)}${this.deleteData ? '?delete_data=1' : ''}`, { method: 'DELETE' });
                pk95.notice('success', `Freigabe ${this.deleting} gelöscht.`); this.deleting = null; await this.load();
            } catch (e) { pk95.notice('error', e.message); }
        },
        async openSnapshots(sh) { this.snapshotsFor = sh.name; this.snapshots = null; this.snapshotsError = ''; await this.loadSnapshots(); },
        async loadSnapshots() {
            try { this.snapshots = await pk95.api(`/api/shares/${encodeURIComponent(this.snapshotsFor)}/snapshots`); }
            catch (e) { this.snapshotsError = e.message; }
        },
        async snapshotNow() {
            try {
                const res = await pk95.api(`/api/shares/${encodeURIComponent(this.snapshotsFor)}/snapshots`, { method: 'POST' });
                pk95.notice('success', 'Die Vorgängerversion wird angelegt.');
                for (let i = 0; i < 60 && res && res.job; i++) {
                    await new Promise((r) => setTimeout(r, 2000));
                    const job = await pk95.api(`/api/jobs/${res.job.id}`);
                    if (job.state === 'done' || job.state === 'failed') { if (job.state === 'failed') pk95.notice('error', job.error); break; }
                }
                await this.loadSnapshots();
            } catch (e) { pk95.notice('error', e.message); }
        },
        deleteSnapshot(s) {
            this.$store.confirm.ask({ title: 'Vorgängerversion löschen?', text: `Der Stand vom ${fmt.when(s.created_at)} wird gelöscht.`, button: 'Löschen',
                ok: async () => {
                    try { await pk95.api(`/api/shares/${encodeURIComponent(this.snapshotsFor)}/snapshots/${encodeURIComponent(s.id)}`, { method: 'DELETE' }); }
                    catch (e) { pk95.notice('error', e.message); }
                    setTimeout(() => this.loadSnapshots(), 1500);
                } });
        },
        keptBy(s) { return (s.kept_by || []).map((k) => ({ recent: 'letzte', daily: 'täglich', weekly: 'wöchentlich' }[k] || k)).join(', ') || '–'; },
    }));

    Alpine.data('fileSessions', () => ({
        fmt,
        loaded: false, notReady: false, loadError: '', sessions: [], files: [], filesError: '', share: '', shareOptions: [], timer: null,
        async init() { await this.load(); this.timer = setInterval(() => this.load(), 15000); },
        async load() {
            try {
                this.sessions = (await pk95.api('/api/sessions')).items || [];
                this.notReady = false; this.loadError = '';
                if (!this.shareOptions.length) this.shareOptions = ((await pk95.api('/api/shares')).items || []).map((s) => s.name);
            } catch (e) { if (e.status === 409) this.notReady = true; else this.loadError = e.message; }
            await this.loadFiles();
            this.loaded = true;
        },
        async loadFiles() {
            if (this.notReady) return;
            try { this.files = (await pk95.api(`/api/open-files${this.share ? '?share=' + encodeURIComponent(this.share) : ''}`)).items || []; this.filesError = ''; }
            catch (e) { this.filesError = e.message; }
        },
        machine(s) {
            const proto = String(s.protocol || '').replace(/_/g, '.');
            return `${s.machine || ''} · ${proto}${s.encrypted ? ' · verschlüsselt' : s.signed ? ' · signiert' : ''}`;
        },
        disconnect(s) {
            this.$store.confirm.ask({ title: 'Sitzung trennen?', button: 'Sitzung trennen',
                text: `Die Verbindung von ${s.user || '?'} wird getrennt. Offene Dateien dieses Rechners werden ohne Speichern geschlossen; Windows verbindet beim nächsten Zugriff neu.`,
                ok: async () => {
                    try { await pk95.api(`/api/sessions/${encodeURIComponent(s.id)}`, { method: 'DELETE' }); pk95.notice('success', 'Sitzung getrennt.'); }
                    catch (e) { pk95.notice('error', e.message); }
                    await this.load();
                } });
        },
    }));
});
