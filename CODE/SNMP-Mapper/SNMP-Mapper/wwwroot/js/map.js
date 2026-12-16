window.snmpMap = {
    // Converts client coordinates to map coordinates, accounting for pan/zoom.
    toSvg: function (svg, x, y) {
        if (!svg || !svg.getScreenCTM) return [x, y];
        const vp = svg.querySelector('.map-viewport') || svg;
        const pt = svg.createSVGPoint();
        pt.x = x;
        pt.y = y;
        const r = pt.matrixTransform(vp.getScreenCTM().inverse());
        return [r.x, r.y];
    },

    // Google-maps style wheel zoom (around the cursor) and drag-to-pan on empty background.
    initPanZoom: function (svg) {
        if (!svg || svg._panZoom) return;
        const st = { x: 0, y: 0, k: 1 };
        svg._panZoom = st;
        const apply = () => {
            const vp = svg.querySelector('.map-viewport');
            if (vp) vp.setAttribute('transform', `translate(${st.x},${st.y}) scale(${st.k})`);
        };
        svg._applyPanZoom = apply;
        const local = (cx, cy) => {
            const pt = svg.createSVGPoint();
            pt.x = cx; pt.y = cy;
            return pt.matrixTransform(svg.getScreenCTM().inverse());
        };
        svg.addEventListener('wheel', e => {
            e.preventDefault();
            const p = local(e.clientX, e.clientY);
            const k = Math.min(8, Math.max(0.1, st.k * Math.exp(-e.deltaY * 0.0015)));
            st.x = p.x - (p.x - st.x) * (k / st.k);
            st.y = p.y - (p.y - st.y) * (k / st.k);
            st.k = k;
            apply();
        }, { passive: false });

        let pan = null;
        svg.addEventListener('pointerdown', e => {
            const bg = e.target.classList && e.target.classList.contains('map-bg');
            const tool = svg.dataset.tool || 'select';
            if (e.button === 1 || (e.button === 0 && bg && tool === 'select')) {
                pan = { p: local(e.clientX, e.clientY), x: st.x, y: st.y, moved: false };
                svg.setPointerCapture(e.pointerId);
                svg.classList.add('panning');
                if (e.button === 1) e.preventDefault();
            }
        });
        svg.addEventListener('pointermove', e => {
            if (!pan) return;
            const p = local(e.clientX, e.clientY);
            st.x = pan.x + (p.x - pan.p.x);
            st.y = pan.y + (p.y - pan.p.y);
            pan.moved = true;
            apply();
        });
        const end = e => {
            if (!pan) return;
            if (pan.moved) svg._suppressClick = true;
            pan = null;
            svg.classList.remove('panning');
            try { svg.releasePointerCapture(e.pointerId); } catch { }
        };
        svg.addEventListener('pointerup', end);
        svg.addEventListener('pointercancel', end);
        // Don't treat the end of a pan drag as a background click.
        svg.addEventListener('click', e => {
            if (svg._suppressClick) { svg._suppressClick = false; e.stopPropagation(); }
        }, true);
        apply();
    },

    reapply: function (svg) { if (svg && svg._applyPanZoom) svg._applyPanZoom(); },

    setTool: function (svg, tool) { if (svg) svg.dataset.tool = tool; },

    zoom: function (svg, factor) {
        const st = svg && svg._panZoom;
        if (!st) return;
        const vb = svg.viewBox.baseVal;
        const cx = vb.width / 2, cy = vb.height / 2;
        const k = Math.min(8, Math.max(0.1, st.k * factor));
        st.x = cx - (cx - st.x) * (k / st.k);
        st.y = cy - (cy - st.y) * (k / st.k);
        st.k = k;
        svg._applyPanZoom();
    },

    // Fits the given map-space bounding box into view.
    fit: function (svg, minX, minY, maxX, maxY) {
        const st = svg && svg._panZoom;
        if (!st) return;
        const vb = svg.viewBox.baseVal, pad = 60;
        const w = Math.max(1, maxX - minX + pad * 2), h = Math.max(1, maxY - minY + pad * 2);
        const k = Math.min(4, Math.max(0.1, Math.min(vb.width / w, vb.height / h)));
        st.k = k;
        st.x = vb.width / 2 - (minX + maxX) / 2 * k;
        st.y = vb.height / 2 - (minY + maxY) / 2 * k;
        svg._applyPanZoom();
    },

    confirm: function (msg) { return window.confirm(msg); },
    prompt: function (msg, def) { return window.prompt(msg, def || ''); }
};
