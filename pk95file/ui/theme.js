/*
 * Light or dark appearance before the page draws (no flash): load it blocking in <head>,
 * <script src="/ui/theme.js"></script>. Same key as PK95 Core ("color-theme").
 */
window.pk95ApplyTheme = function () {
    let dark;
    try {
        const stored = localStorage.getItem('color-theme');
        dark = stored === 'dark' || (stored === null && window.matchMedia('(prefers-color-scheme: dark)').matches);
    } catch (e) {
        dark = window.matchMedia('(prefers-color-scheme: dark)').matches;
    }
    document.documentElement.classList.toggle('dark', dark);
};
window.pk95ApplyTheme();
