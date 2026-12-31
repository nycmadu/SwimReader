// The clock on the login screen's top panel, in the desktop's format (desktop/desktop.js).
(function () {
    'use strict';
    function tick() {
        var el = document.getElementById('lclock');
        if (!el) return;
        var d = new Date();
        el.textContent = d.toLocaleDateString('en-US', { weekday: 'short', month: 'short', day: 'numeric' }) + ', ' +
            d.toLocaleTimeString('en-US', { hour: 'numeric', minute: '2-digit' }) + '   ' +
            String(d.getUTCHours()).padStart(2, '0') + String(d.getUTCMinutes()).padStart(2, '0') + 'Z';
    }
    tick();
    setInterval(tick, 10000);
})();
