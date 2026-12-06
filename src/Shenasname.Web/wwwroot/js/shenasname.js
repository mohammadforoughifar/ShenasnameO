/* Shenasname UI helpers — CSP-safe, no eval(), no inline event handlers */
(function () {
    'use strict';

    let clipboardTimer = null;
    window.shenasnameCopySecure = async function (text, clearAfterSeconds) {
        try {
            await navigator.clipboard.writeText(text);
            if (clipboardTimer) clearTimeout(clipboardTimer);
            if (clearAfterSeconds > 0) {
                clipboardTimer = setTimeout(async () => {
                    try {
                        const current = await navigator.clipboard.readText().catch(() => null);
                        if (current === text) await navigator.clipboard.writeText('');
                    } catch { /* clipboard permission may restrict reading; best-effort clear */ }
                }, clearAfterSeconds * 1000);
            }
            return true;
        } catch {
            return false;
        }
    };

    window.shenasnameClearClipboard = async function () {
        if (clipboardTimer) { clearTimeout(clipboardTimer); clipboardTimer = null; }
        try { await navigator.clipboard.writeText(''); } catch { }
    };

    // Prints a server-generated SVG label in an isolated print window (no HTML injection: SVG comes from our own origin).
    window.shenasnamePrintLabel = function (svgUrl) {
        // Open synchronously inside the user click gesture to avoid popup blockers.
        const win = window.open('', '_blank', 'width=640,height=420');
        if (!win) return;
        const img = new Image();
        img.onload = function () {
            win.document.open();
            win.document.write('<!DOCTYPE html><html dir="rtl"><head><meta charset="utf-8"><title>چاپ برچسب شناسنامه</title><style>@page{size:auto;margin:0}body{margin:0;padding:4mm;display:flex;justify-content:center;align-items:center}img{max-width:100%}</style></head><body></body></html>');
            win.document.body.appendChild(img.cloneNode());
            win.document.close();
            win.focus();
            setTimeout(() => { win.print(); win.close(); }, 250);
        };
        img.src = svgUrl;
    };

    const charts = {};
    function upsertChart(key, canvasId, config) {
        const el = document.getElementById(canvasId);
        if (!el || typeof Chart === 'undefined') return;
        if (charts[key]) { charts[key].destroy(); delete charts[key]; }
        charts[key] = new Chart(el, config);
    }

    window.shenasnameRenderDashboardCharts = function (model) {
        if (!model) return;
        const faFont = "'IRANSansX', 'font-primary', Tahoma, sans-serif";

        upsertChart('donut', 'fleetDonutChart', {
            type: 'doughnut',
            data: {
                labels: model.fleetLabels || [],
                datasets: [{
                    data: model.fleetCounts || [],
                    backgroundColor: ['#28c76f', '#ea5455', '#7367f0', '#ff9f43', '#00cfe8'],
                    borderWidth: 2,
                    borderColor: '#ffffff',
                    hoverOffset: 6
                }]
            },
            options: {
                responsive: true, maintainAspectRatio: false, cutout: '70%',
                plugins: {
                    legend: { position: 'bottom', labels: { font: { family: faFont, size: 11 }, boxWidth: 10, usePointStyle: true } },
                    tooltip: { rtl: true, bodyFont: { family: faFont }, titleFont: { family: faFont } }
                }
            }
        });

        upsertChart('dept', 'departmentBarChart', {
            type: 'bar',
            data: {
                labels: model.deptLabels || [],
                datasets: [{
                    label: 'امتیاز امنیت (%)',
                    data: model.deptScores || [],
                    backgroundColor: (model.deptScores || []).map(s => s >= 85 ? '#28c76f' : (s >= 70 ? '#ff9f43' : '#ea5455')),
                    borderRadius: 6, barThickness: 15
                }]
            },
            options: {
                indexAxis: 'y', responsive: true, maintainAspectRatio: false,
                plugins: { legend: { display: false }, tooltip: { rtl: true, bodyFont: { family: faFont }, titleFont: { family: faFont } } },
                scales: {
                    x: { min: 0, max: 100, grid: { color: 'rgba(0,0,0,0.04)' } },
                    y: { grid: { display: false }, ticks: { font: { family: faFont, size: 11 } } }
                }
            }
        });

        upsertChart('security', 'securityRadarChart', {
            type: 'radar',
            data: {
                labels: ['آنتی‌ویروس', 'فایروال', 'UAC', 'رمزنگاری دیسک', 'بدون SMBv1', 'امنیت کلی'],
                datasets: [{
                    label: 'پوشش ناوگان (%)',
                    data: model.securityCoverage || [],
                    backgroundColor: 'rgba(115, 103, 240, 0.18)',
                    borderColor: '#7367f0',
                    pointBackgroundColor: '#7367f0',
                    borderWidth: 2
                }]
            },
            options: {
                responsive: true, maintainAspectRatio: false,
                plugins: { legend: { display: false }, tooltip: { rtl: true, bodyFont: { family: faFont }, titleFont: { family: faFont } } },
                scales: { r: { min: 0, max: 100, ticks: { stepSize: 25, backdropColor: 'transparent' }, pointLabels: { font: { family: faFont, size: 10 } } } }
            }
        });
    };

    window.shenasnameStartClock = function (dotnetRef) {
        if (window.__shenasnameClockTimer) clearInterval(window.__shenasnameClockTimer);
        const tick = () => {
            const el = document.getElementById('live-topbar-clock');
            if (el) {
                // Iran time = UTC + 3:30
                const now = new Date(Date.now() + (3.5 * 60 * 60 * 1000));
                el.textContent = now.toISOString().substring(11, 19);
            }
            if (dotnetRef) dotnetRef.invokeMethodAsync('OnClockTick').catch(() => {
                clearInterval(window.__shenasnameClockTimer);
            });
        };
        tick();
        window.__shenasnameClockTimer = setInterval(tick, 1000);
    };

    window.shenasnameScrollToBottom = function (id) {
        const el = document.getElementById(id);
        if (el) el.scrollTop = el.scrollHeight;
    };

    window.shenasnameDownloadFile = function (fileName, base64) {
        const bin = atob(base64);
        const bytes = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
        const blob = new Blob([bytes]);
        const a = document.createElement('a');
        a.href = URL.createObjectURL(blob);
        a.download = fileName;
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(a.href), 2000);
    };

    // ==================== Phase 2 Group 2: Datacenter & Security Charts ====================
    const faChartFont = "'IRANSansX', 'font-primary', Tahoma, sans-serif";
    function lineOptions(yTitle) {
        return {
            responsive: true, maintainAspectRatio: false,
            interaction: { mode: 'index', intersect: false },
            plugins: {
                legend: { position: 'bottom', labels: { font: { family: faChartFont, size: 11 }, boxWidth: 10, usePointStyle: true } },
                tooltip: { rtl: true, bodyFont: { family: faChartFont }, titleFont: { family: faChartFont } }
            },
            scales: {
                x: { grid: { display: false }, ticks: { maxTicksLimit: 8, font: { family: faChartFont, size: 10 } } },
                y: { beginAtZero: true, title: { display: !!yTitle, text: yTitle || '', font: { family: faChartFont, size: 10 } }, grid: { color: 'rgba(0,0,0,0.04)' } }
            }
        };
    }

    window.shenasnameRenderSophosCharts = function (model) {
        if (!model) return;
        upsertChart('sophos_sys', 'sophosSysChart', {
            type: 'line',
            data: {
                labels: model.labels || [],
                datasets: [
                    { label: 'CPU (%)', data: model.cpu || [], borderColor: '#7367f0', backgroundColor: 'rgba(115,103,240,0.08)', fill: true, tension: 0.35, pointRadius: 0, borderWidth: 2 },
                    { label: 'RAM (%)', data: model.ram || [], borderColor: '#00cfe8', backgroundColor: 'transparent', tension: 0.35, pointRadius: 0, borderWidth: 2 },
                    { label: 'کاربران آنلاین', data: model.users || [], borderColor: '#ff9f43', backgroundColor: 'transparent', tension: 0.35, pointRadius: 0, borderWidth: 1.5, borderDash: [4, 4] }
                ]
            },
            options: lineOptions('%')
        });
        upsertChart('sophos_wan', 'sophosWanChart', {
            type: 'line',
            data: {
                labels: model.labels || [],
                datasets: [
                    { label: 'دانلود / Rx (Mbps)', data: model.rx || [], borderColor: '#28c76f', backgroundColor: 'rgba(40,199,111,0.08)', fill: true, tension: 0.35, pointRadius: 0, borderWidth: 2 },
                    { label: 'آپلود / Tx (Mbps)', data: model.tx || [], borderColor: '#ea5455', backgroundColor: 'transparent', tension: 0.35, pointRadius: 0, borderWidth: 2 }
                ]
            },
            options: lineOptions('Mbps')
        });
    };

    window.shenasnameRenderHardwareCharts = function (model) {
        if (!model) return;
        upsertChart('hw_tiers', 'hwTierChart', {
            type: 'doughnut',
            data: {
                labels: ['مدرن / High-End', 'استاندارد اداری', 'فرسوده (نیازمند تعویض)'],
                datasets: [{ data: model.tiers || [0, 0, 0], backgroundColor: ['#28c76f', '#7367f0', '#ea5455'], borderWidth: 2, borderColor: '#fff', hoverOffset: 6 }]
            },
            options: {
                responsive: true, maintainAspectRatio: false, cutout: '68%',
                plugins: {
                    legend: { position: 'bottom', labels: { font: { family: faChartFont, size: 11 }, boxWidth: 10, usePointStyle: true } },
                    tooltip: { rtl: true, bodyFont: { family: faChartFont }, titleFont: { family: faChartFont } }
                }
            }
        });
    };

    window.shenasnameRenderSecurityCenterCharts = function (model) {
        if (!model) return;
        upsertChart('sec_risk', 'secRiskChart', {
            type: 'doughnut',
            data: {
                labels: ['عادی (≥۸۰)', 'هشدار (۶۰-۷۹)', 'بحرانی (<۶۰)', 'نادیده‌گرفته‌شده'],
                datasets: [{ data: model.risks || [0, 0, 0, 0], backgroundColor: ['#28c76f', '#ff9f43', '#ea5455', '#82868b'], borderWidth: 2, borderColor: '#fff', hoverOffset: 6 }]
            },
            options: {
                responsive: true, maintainAspectRatio: false, cutout: '68%',
                plugins: {
                    legend: { position: 'bottom', labels: { font: { family: faChartFont, size: 11 }, boxWidth: 10, usePointStyle: true } },
                    tooltip: { rtl: true, bodyFont: { family: faChartFont }, titleFont: { family: faChartFont } }
                }
            }
        });
    };

    window.shenasnameDestroyGroup2Charts = function () {
        ['sophos_sys', 'sophos_wan', 'hw_tiers', 'sec_risk'].forEach(k => {
            if (charts[k]) { charts[k].destroy(); delete charts[k]; }
        });
    };

    // ==================== Phase 2: Network Topology (vis-network, CSP-safe) ====================
    const topologies = {};
    const faFont = "'IRANSansX', 'font-primary', Tahoma, sans-serif";

    function shapeForType(type) {
        switch (type) {
            case 'switch': return { shape: 'box', size: 22, margin: { top: 9, bottom: 9, left: 13, right: 13 } };
            case 'ups': return { shape: 'diamond', size: 16 };
            case 'mikrotik': return { shape: 'hexagon', size: 20 };
            case 'camera': return { shape: 'square', size: 13 };
            case 'nvr': return { shape: 'database', size: 18 };
            case 'server': return { shape: 'box', size: 16, margin: 8 };
            case 'printer': return { shape: 'triangle', size: 13 };
            case 'voip': return { shape: 'ellipse', size: 13 };
            default: return { shape: 'dot', size: 11 };
        }
    }

    window.shenasnameRenderTopology = function (elementId, model, dotnetRef, hierarchical) {
        const el = document.getElementById(elementId);
        if (!el || typeof vis === 'undefined' || !model) return;
        if (topologies[elementId]) { topologies[elementId].destroy(); delete topologies[elementId]; }

        const nodes = (model.nodes || []).map(n => {
            const base = shapeForType(n.type);
            const isBox = base.shape === 'box';
            return Object.assign({
                id: n.id,
                label: n.subTitle ? (n.label + '\n' + n.subTitle) : n.label,
                title: undefined, // Blazor renders the rich details panel safely; avoid raw HTML tooltips
                color: isBox
                    ? { background: '#ffffff', border: n.statusColor, highlight: { background: '#f6f4ff', border: n.statusColor }, hover: { background: '#fafbff', border: n.statusColor } }
                    : { background: n.statusColor, border: '#ffffff', highlight: { background: n.statusColor, border: '#2b2c40' } },
                borderWidth: isBox ? 2.5 : 2,
                shadow: { enabled: true, size: 6, color: 'rgba(0,0,0,0.08)' },
                font: { face: faFont, size: n.type === 'switch' ? 12 : 11, color: '#384551', multi: false, vadjust: isBox ? 0 : 2 },
                level: hierarchical ? n.level : undefined
            }, base);
        });

        const nodeIds = new Set(nodes.map(n => n.id));
        const edges = (model.edges || []).filter(e => nodeIds.has(e.fromNodeId) && nodeIds.has(e.toNodeId) && e.fromNodeId !== e.toNodeId).map(e => {
            let color = '#b8bec9', dashes = false, width = 2;
            if (e.linkType === 'Fiber') { color = e.isUp ? '#7367f0' : '#ea5455'; width = 3; }
            else if (e.linkType === 'Wireless') { color = e.isUp ? '#9b51e0' : '#ea5455'; dashes = [3, 5]; width = 3; }
            else if (e.linkType === 'Power') { color = e.isUp ? '#00cfe8' : '#ea5455'; dashes = [2, 3]; width = 1.5; }
            else { color = e.isUp ? '#28c76f' : '#ff9f43'; width = 1.6; }
            return {
                from: e.fromNodeId, to: e.toNodeId, label: e.label || undefined,
                color: { color: color, highlight: '#7367f0', hover: color },
                width: width, dashes: dashes, smooth: { type: hierarchical ? 'cubicBezier' : 'continuous', forceDirection: hierarchical ? 'vertical' : 'none', roundness: 0.4 },
                font: { face: faFont, size: 9, color: '#697a8d', align: 'middle', strokeWidth: 4, strokeColor: '#ffffff' }
            };
        });

        const options = {
            autoResize: true,
            interaction: { hover: true, tooltipDelay: 150, navigationButtons: false, keyboard: false, multiselect: false },
            layout: hierarchical
                ? { hierarchical: { enabled: true, direction: 'UD', sortMethod: 'directed', levelSeparation: 135, nodeSeparation: 190, treeSpacing: 210, blockShifting: true, edgeMinimization: true, parentCentralization: true } }
                : { randomSeed: 42, improvedLayout: true },
            physics: hierarchical ? { enabled: false } : { solver: 'forceAtlas2Based', forceAtlas2Based: { gravitationalConstant: -55, springLength: 120, springConstant: 0.06 }, stabilization: { iterations: 140 } }
        };

        const network = new vis.Network(el, { nodes: new vis.DataSet(nodes), edges: new vis.DataSet(edges) }, options);
        network.on('selectNode', params => {
            if (params.nodes && params.nodes.length > 0 && dotnetRef)
                dotnetRef.invokeMethodAsync('OnTopologyNodeSelected', params.nodes[0]).catch(() => { });
        });
        network.on('deselectNode', () => {
            if (dotnetRef) dotnetRef.invokeMethodAsync('OnTopologyNodeDeselected').catch(() => { });
        });
        network.once('stabilizationIterationsDone', () => network.fit({ animation: { duration: 300 } }));
        if (hierarchical) setTimeout(() => network.fit({ animation: { duration: 250 } }), 80);
        topologies[elementId] = network;
    };

    window.shenasnameTopologyControl = function (elementId, action) {
        const net = topologies[elementId];
        if (!net) return;
        if (action === 'fit') net.fit({ animation: { duration: 300 } });
        else if (action === 'zoomIn') net.moveTo({ scale: net.getScale() * 1.2, animation: { duration: 200 } });
        else if (action === 'zoomOut') net.moveTo({ scale: net.getScale() / 1.2, animation: { duration: 200 } });
    };

    window.shenasnameDisposeTopology = function (elementId) {
        if (topologies[elementId]) { topologies[elementId].destroy(); delete topologies[elementId]; }
    };

    // ==================== Phase 2: Interactive Factory Map (Pointer Events, no inline handlers) ====================
    const mapCleanups = {};
    window.shenasnameInitInteractiveMap = function (canvasId, dotnetRef) {
        const canvas = document.getElementById(canvasId);
        if (!canvas) return;
        if (mapCleanups[canvasId]) mapCleanups[canvasId]();

        let drag = null;
        const onDown = e => {
            const nodeEl = e.target.closest('[data-map-node]');
            if (!nodeEl || !canvas.contains(nodeEl)) return;
            e.preventDefault();
            nodeEl.setPointerCapture(e.pointerId);
            drag = { el: nodeEl, id: nodeEl.getAttribute('data-map-node'), editable: nodeEl.getAttribute('data-editable') === 'true', startX: e.clientX, startY: e.clientY, moved: false, rect: canvas.getBoundingClientRect() };
        };
        const onMove = e => {
            if (!drag) return;
            const dx = e.clientX - drag.startX, dy = e.clientY - drag.startY;
            if (!drag.moved && Math.hypot(dx, dy) < 4) return;
            if (!drag.editable) return;
            drag.moved = true;
            const x = Math.min(98, Math.max(2, ((e.clientX - drag.rect.left) / drag.rect.width) * 100));
            const y = Math.min(97, Math.max(3, ((e.clientY - drag.rect.top) / drag.rect.height) * 100));
            drag.el.style.left = x + '%';
            drag.el.style.top = y + '%';
        };
        const onUp = e => {
            if (!drag) return;
            const d = drag;
            drag = null;
            try { d.el.releasePointerCapture(e.pointerId); } catch { }
            if (d.moved) {
                const x = Math.round(((e.clientX - d.rect.left) / d.rect.width) * 1000) / 10;
                const y = Math.round(((e.clientY - d.rect.top) / d.rect.height) * 1000) / 10;
                const cx = Math.min(98, Math.max(2, x)), cy = Math.min(97, Math.max(3, y));
                if (dotnetRef) dotnetRef.invokeMethodAsync('OnMapNodeMoved', d.id, cx, cy).catch(() => { });
            } else if (dotnetRef) {
                dotnetRef.invokeMethodAsync('OnMapNodeSelected', d.id).catch(() => { });
            }
        };
        canvas.addEventListener('pointerdown', onDown);
        canvas.addEventListener('pointermove', onMove);
        canvas.addEventListener('pointerup', onUp);
        canvas.addEventListener('pointercancel', onUp);
        mapCleanups[canvasId] = () => {
            canvas.removeEventListener('pointerdown', onDown);
            canvas.removeEventListener('pointermove', onMove);
            canvas.removeEventListener('pointerup', onUp);
            canvas.removeEventListener('pointercancel', onUp);
        };
    };

    window.shenasnameDisposeInteractiveMap = function (canvasId) {
        if (mapCleanups[canvasId]) { mapCleanups[canvasId](); delete mapCleanups[canvasId]; }
    };
})();
