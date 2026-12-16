// Adds click-to-sort headers and per-column filter inputs to every <table> with a <thead>.
// Works with Blazor re-renders: a MutationObserver re-applies sort/filter whenever rows change.
// Opt out with class "no-enhance" on the table; opt a column out of filtering with data-nofilter on its <th>.
(function () {
    const UNITS = { k: 1e3, m: 1e6, g: 1e9, t: 1e12, kb: 1024, mb: 1024 ** 2, gb: 1024 ** 3, tb: 1024 ** 4 };

    function cellValue(row, idx) {
        const cell = row.cells[idx];
        if (!cell) return '';
        return (cell.dataset.sort ?? cell.textContent).trim();
    }

    function parse(v) {
        const m = /^(-?\d+(?:[.,]\d+)?)\s*([a-zA-Z%]*)/.exec(v);
        if (!m) return null;
        let n = parseFloat(m[1].replace(',', '.'));
        const u = m[2].toLowerCase().replace(/(bps|b\/s|ib|s)$/, '').replace(/^(\w)i?$/, '$1');
        if (UNITS[u]) n *= UNITS[u];
        else if (m[2].toLowerCase() === 'kb' || m[2].toLowerCase() === 'mb' || m[2].toLowerCase() === 'gb') n *= UNITS[m[2].toLowerCase()];
        return n;
    }

    const IPV4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\/(\d{1,2}))?(?::(\d+))?/;

    function ipKey(v) {
        const m = IPV4.exec(v);
        if (!m) return null;
        return m.slice(1, 5).reduce((n, o) => n * 256 + Math.min(255, +o), 0) * 1e6
            + (m[5] ? +m[5] * 1e4 : 0) + (m[6] ? +m[6] : 0);
    }

    function compare(a, b) {
        const ia = ipKey(a), ib = ipKey(b);
        if (ia !== null && ib !== null) return ia - ib;
        if (ia !== null) return -1;
        if (ib !== null) return 1;
        const na = parse(a), nb = parse(b);
        if (na !== null && nb !== null) return na - nb;
        if (na !== null) return -1;
        if (nb !== null) return 1;
        return a.localeCompare(b, undefined, { numeric: true, sensitivity: 'base' });
    }

    function apply(table) {
        const st = table._enh;
        const tbody = table.tBodies[0];
        if (!tbody) return;
        st.observer.disconnect();
        const rows = Array.from(tbody.rows);
        if (st.col >= 0) {
            const sorted = rows.slice().sort((r1, r2) => st.dir * compare(cellValue(r1, st.col), cellValue(r2, st.col)));
            sorted.forEach((r, i) => { if (tbody.rows[i] !== r) tbody.insertBefore(r, tbody.rows[i] || null); });
        }
        rows.forEach(r => {
            const show = st.filters.every((f, i) => !f || cellValue(r, i).toLowerCase().includes(f));
            r.style.display = show ? '' : 'none';
        });
        observe(table);
    }

    function observe(table) {
        const tbody = table.tBodies[0];
        if (tbody) table._enh.observer.observe(tbody, { childList: true, subtree: true, characterData: true });
    }

    function enhance(table) {
        if (table._enh || table.classList.contains('no-enhance') || !table.tHead) return;
        const headRow = table.tHead.rows[0];
        if (!headRow || headRow.cells.length === 0) return;
        const st = table._enh = { col: -1, dir: 1, filters: [], observer: null };
        let pending = false;
        st.observer = new MutationObserver(() => {
            if (pending) return;
            pending = true;
            requestAnimationFrame(() => { pending = false; apply(table); });
        });

        const filterRow = document.createElement('tr');
        filterRow.className = 'table-filter-row';
        Array.from(headRow.cells).forEach((th, i) => {
            st.filters[i] = '';
            th.classList.add('sortable');
            th.title = 'Click to sort';
            th.addEventListener('click', e => {
                if (e.target.closest('input,button,a,select')) return;
                st.dir = st.col === i ? -st.dir : 1;
                st.col = i;
                headRow.querySelectorAll('th').forEach(h => h.classList.remove('sort-asc', 'sort-desc'));
                th.classList.add(st.dir > 0 ? 'sort-asc' : 'sort-desc');
                apply(table);
            });
            const td = document.createElement('th');
            if (th.textContent.trim() && !('nofilter' in th.dataset)) {
                const input = document.createElement('input');
                input.className = 'form-control form-control-sm';
                input.placeholder = 'Filter';
                input.addEventListener('input', () => { st.filters[i] = input.value.trim().toLowerCase(); apply(table); });
                td.appendChild(input);
            }
            filterRow.appendChild(td);
        });
        table.tHead.appendChild(filterRow);
        observe(table);
    }

    function scan() { document.querySelectorAll('table').forEach(enhance); }

    new MutationObserver(scan).observe(document.documentElement, { childList: true, subtree: true });
    document.addEventListener('DOMContentLoaded', scan);
})();
