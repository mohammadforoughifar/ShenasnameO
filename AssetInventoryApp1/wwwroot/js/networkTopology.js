(function () {

    "use strict";

    let currentNetwork = null;
    let currentDotNetRef = null;
    const svgIconCache = new Map();

    // -------------------------------------------
    // Status Colors
    // -------------------------------------------
    function getStatusColor(status) {
        switch ((status || "").toLowerCase()) {
            case "online":
                return "#20BF6B";
            case "offline":
                return "#EB3B5A";
            default:
                return "#64748B";
        }
    }

    // -------------------------------------------
    // Normalize Device Category (Including MikroTik Antenna Types & VoIP)
    // -------------------------------------------
    function getDeviceCategory(type) {
        const value = (type || "").toLowerCase();

        if (value.includes("antenna-panel") || value.includes("qrt") || value.includes("sxt")) return "antenna-panel";
        if (value.includes("antenna-sector") || value.includes("metal") || value.includes("basebox")) return "antenna-sector";
        if (value.includes("antenna") || value.includes("mikrotik") || value.includes("lhg") || value.includes("disc") || value.includes("آنتن")) return "antenna-dish";
        if (value.includes("core")) return "core";
        if (value.includes("router") || value.includes("firewall")) return "router";
        if (value.includes("switch")) return "switch";
        if (value.includes("voip") || value.includes("phone") || value.includes("yealink") || value.includes("تلفن")) return "voip";
        if (value.includes("nvr")) return "nvr";
        if (value.includes("server")) return "server";
        if (value.includes("ptz") || value.includes("speed")) return "ptz";
        if (value.includes("dome") || value.includes("دام")) return "dome";
        if (value.includes("bullet") || value.includes("بولت") || value.includes("camera")) return "bullet";
        if (value.includes("ups")) return "ups";
        if (value.includes("printer")) return "printer";
        if (value.includes("computer") || value.includes("client") || value.includes("pc")) return "computer";

        return "computer";
    }

    // -------------------------------------------
    // Generate Crisp Vector SVG Icon (Data URI) per Device Type & Status
    // -------------------------------------------
    function getDeviceSvgDataUri(type, status, customColor) {
        const category = getDeviceCategory(type);
        const normStatus = (status || "unknown").toLowerCase();
        const strokeColor = customColor || getStatusColor(normStatus);
        const cacheKey = category + "_" + normStatus + "_" + strokeColor;

        if (svgIconCache.has(cacheKey)) {
            return svgIconCache.get(cacheKey);
        }

        const bgFill = normStatus === "offline"
            ? "#FFF5F5"
            : (strokeColor.toLowerCase() === "#f59e0b" ? "#FFFBEB" : (normStatus === "online" ? "#F0FDF4" : "#F8FAFC"));
        const iconColor = "#1E293B";

        let innerGraphic = "";

        switch (category) {
            case "antenna-dish":
                // آیکون دیش رادیویی میکروتیک (LHG 5 ac / Dish)
                innerGraphic = `
                    <path d="M24 14a16 16 0 0 0 0 28" fill="#E0F2FE" stroke="#0284C7" stroke-width="2.5"/>
                    <line x1="24" y1="14" x2="24" y2="42" stroke="#1E293B" stroke-width="2"/>
                    <line x1="24" y1="28" x2="36" y2="28" stroke="#1E293B" stroke-width="2.2"/>
                    <circle cx="37" cy="28" r="2.8" fill="#F59E0B"/>
                    <path d="M42 20a11 11 0 0 1 0 16M47 16a17 17 0 0 1 0 24" fill="none" stroke="#F59E0B" stroke-width="2.2" stroke-linecap="round"/>
                    <path d="M20 42l-4 9h14l-4-9" fill="#334155"/>
                `;
                break;

            case "antenna-panel":
                // آیکون آنتن پنلی میکروتیک (QRT / SXT)
                innerGraphic = `
                    <rect x="14" y="13" width="22" height="28" rx="4" fill="#E0F2FE" stroke="#0284C7" stroke-width="2.4"/>
                    <line x1="25" y1="41" x2="25" y2="50" stroke="#334155" stroke-width="3"/>
                    <line x1="18" y1="50" x2="32" y2="50" stroke="#334155" stroke-width="3" stroke-linecap="round"/>
                    <path d="M41 19a10 10 0 0 1 0 16M46 14a16 16 0 0 1 0 26" fill="none" stroke="#F59E0B" stroke-width="2.4" stroke-linecap="round"/>
                `;
                break;

            case "antenna-sector":
                // آیکون رادیو دکل میکروتیک (Metal 2SHPn / BaseBox)
                innerGraphic = `
                    <line x1="32" y1="26" x2="32" y2="50" stroke="#334155" stroke-width="3.2"/>
                    <line x1="22" y1="50" x2="42" y2="50" stroke="#334155" stroke-width="3" stroke-linecap="round"/>
                    <circle cx="32" cy="22" r="4.5" fill="#F59E0B"/>
                    <path d="M22 14a13 13 0 0 0 0 16M42 14a13 13 0 0 1 0 16M16 10a20 20 0 0 0 0 24M48 10a20 20 0 0 1 0 24" fill="none" stroke="#0284C7" stroke-width="2.2" stroke-linecap="round"/>
                `;
                break;

            case "core":
                innerGraphic = `
                    <rect x="12" y="16" width="40" height="32" rx="6" fill="#1E293B" stroke="${strokeColor}" stroke-width="2"/>
                    <path d="M32 21v22M21 32h22M25 25l14 14M39 25L25 39" stroke="#F59E0B" stroke-width="2.4" stroke-linecap="round"/>
                    <circle cx="32" cy="32" r="5" fill="${strokeColor}"/>
                `;
                break;

            case "switch":
                innerGraphic = `
                    <rect x="8" y="22" width="48" height="20" rx="4" fill="#1E293B" stroke="#334155" stroke-width="1.5"/>
                    <circle cx="14" cy="29" r="2" fill="${strokeColor}"/>
                    <circle cx="14" cy="35" r="2" fill="#38BDF8"/>
                    <rect x="20" y="26" width="5" height="4" rx="1" fill="#94A3B8"/>
                    <rect x="27" y="26" width="5" height="4" rx="1" fill="#94A3B8"/>
                    <rect x="34" y="26" width="5" height="4" rx="1" fill="#94A3B8"/>
                    <rect x="41" y="26" width="5" height="4" rx="1" fill="#F59E0B"/>
                    <rect x="20" y="33" width="5" height="4" rx="1" fill="#94A3B8"/>
                    <rect x="27" y="33" width="5" height="4" rx="1" fill="#94A3B8"/>
                    <rect x="34" y="33" width="5" height="4" rx="1" fill="#94A3B8"/>
                    <rect x="41" y="33" width="5" height="4" rx="1" fill="#F59E0B"/>
                    <rect x="48" y="26" width="5" height="11" rx="1" fill="#F59E0B"/>
                `;
                break;

            case "voip":
                innerGraphic = `
                    <rect x="15" y="16" width="34" height="32" rx="5" fill="#1E293B" stroke="#0EA5E9" stroke-width="1.8"/>
                    <rect x="13" y="14" width="8" height="36" rx="4" fill="#0F172A" stroke="#38BDF8" stroke-width="1.5"/>
                    <rect x="24" y="20" width="21" height="9" rx="1.5" fill="#38BDF8"/>
                    <rect x="25" y="32" width="4" height="3" rx="0.8" fill="#E2E8F0"/>
                    <rect x="32" y="32" width="4" height="3" rx="0.8" fill="#E2E8F0"/>
                    <rect x="39" y="32" width="4" height="3" rx="0.8" fill="#E2E8F0"/>
                    <rect x="25" y="37" width="4" height="3" rx="0.8" fill="#E2E8F0"/>
                    <rect x="32" y="37" width="4" height="3" rx="0.8" fill="#E2E8F0"/>
                    <rect x="39" y="37" width="4" height="3" rx="0.8" fill="#E2E8F0"/>
                    <rect x="25" y="42" width="4" height="3" rx="0.8" fill="#E2E8F0"/>
                    <rect x="32" y="42" width="4" height="3" rx="0.8" fill="#E2E8F0"/>
                    <rect x="39" y="42" width="4" height="3" rx="0.8" fill="#22C55E"/>
                `;
                break;

            case "nvr":
                innerGraphic = `
                    <rect x="9" y="18" width="46" height="24" rx="4" fill="#0F172A" stroke="#0284C7" stroke-width="2"/>
                    <circle cx="16" cy="30" r="3" fill="#EF4444"/>
                    <rect x="23" y="24" width="16" height="4" rx="1" fill="#38BDF8"/>
                    <rect x="23" y="31" width="12" height="3" rx="1" fill="#94A3B8"/>
                    <circle cx="46" cy="30" r="5" fill="none" stroke="#F59E0B" stroke-width="2"/>
                    <circle cx="46" cy="30" r="1.5" fill="#F59E0B"/>
                    <text x="32" y="51" text-anchor="middle" font-family="Tahoma" font-size="8.5" font-weight="bold" fill="#0369A1">NVR</text>
                `;
                break;

            case "dome":
                innerGraphic = `
                    <path d="M14 24h36v4c0 9.9-8.1 18-18 18s-18-8.1-18-18v-4z" fill="#E2E8F0" stroke="${iconColor}" stroke-width="2.2"/>
                    <rect x="11" y="19" width="42" height="6" rx="2.5" fill="#334155"/>
                    <circle cx="32" cy="33" r="6" fill="#1E293B"/>
                    <circle cx="32" cy="33" r="2.5" fill="#38BDF8"/>
                `;
                break;

            case "bullet":
                innerGraphic = `
                    <rect x="12" y="21" width="28" height="16" rx="3" fill="#E2E8F0" stroke="${iconColor}" stroke-width="2.2"/>
                    <polygon points="40,22 51,19 51,39 40,36" fill="#1E293B"/>
                    <path d="M22 37v8h-8" fill="none" stroke="#334155" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/>
                    <circle cx="46" cy="29" r="2.2" fill="#38BDF8"/>
                `;
                break;

            case "ptz":
                innerGraphic = `
                    <path d="M32 13v5M20 18h24v6c0 6.6-5.4 12-12 12s-12-5.4-12-12v-6z" fill="#FEF3C7" stroke="#D97706" stroke-width="2.2"/>
                    <circle cx="32" cy="26" r="4.5" fill="#1E293B"/>
                    <path d="M22 44l10-5 10 5" fill="none" stroke="#D97706" stroke-width="2.2" stroke-linecap="round"/>
                `;
                break;

            case "computer":
                innerGraphic = `
                    <rect x="13" y="16" width="38" height="25" rx="3" fill="#E0F2FE" stroke="#0284C7" stroke-width="2.2"/>
                    <line x1="25" y1="47" x2="39" y2="47" stroke="#334155" stroke-width="3" stroke-linecap="round"/>
                    <line x1="32" y1="41" x2="32" y2="47" stroke="#334155" stroke-width="3"/>
                `;
                break;

            case "printer":
                innerGraphic = `
                    <path d="M20 16h24v8H20z" fill="#E2E8F0" stroke="#334155" stroke-width="2"/>
                    <rect x="13" y="24" width="38" height="16" rx="3" fill="#334155"/>
                    <rect x="20" y="34" width="24" height="12" fill="#FFFFFF" stroke="#334155" stroke-width="2"/>
                    <circle cx="44" cy="29" r="2" fill="${strokeColor}"/>
                `;
                break;

            case "ups":
                innerGraphic = `
                    <rect x="18" y="13" width="28" height="38" rx="4" fill="#1E293B" stroke="#0EA5E9" stroke-width="2"/>
                    <path d="M34 20l-7 11h6l-2 11 8-12h-6l1-10z" fill="#FACC15"/>
                `;
                break;

            case "router":
                innerGraphic = `
                    <circle cx="32" cy="32" r="18" fill="#EFF6FF" stroke="#2563EB" stroke-width="2.2"/>
                    <ellipse cx="32" cy="32" rx="8" ry="18" fill="none" stroke="#2563EB" stroke-width="1.8"/>
                    <line x1="14" y1="32" x2="50" y2="32" stroke="#2563EB" stroke-width="1.8"/>
                `;
                break;

            default:
                innerGraphic = `
                    <rect x="14" y="16" width="36" height="14" rx="2.5" fill="#1E293B"/>
                    <rect x="14" y="34" width="36" height="14" rx="2.5" fill="#1E293B"/>
                    <circle cx="20" cy="23" r="2" fill="${strokeColor}"/>
                    <circle cx="20" cy="41" r="2" fill="${strokeColor}"/>
                `;
                break;
        }

        const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64">
            <rect x="3" y="3" width="58" height="58" rx="14" fill="${bgFill}" stroke="${strokeColor}" stroke-width="3.5"/>
            <circle cx="52" cy="12" r="4.5" fill="${strokeColor}" stroke="#FFFFFF" stroke-width="1.5"/>
            ${innerGraphic}
        </svg>`;

        const dataUri = "data:image/svg+xml;charset=utf-8," + encodeURIComponent(svg);
        svgIconCache.set(cacheKey, dataUri);
        return dataUri;
    }

    function getNodeSize(type) {
        const category = getDeviceCategory(type);
        if (category === "core") return 32;
        if (category === "switch" || category === "router") return 27;
        if (category.startsWith("antenna")) return 25;
        if (category === "nvr" || category === "ups" || category === "server") return 24;
        return 22;
    }

    function showMessage(container, message) {
        if (!container) return;
        container.innerHTML = "";
        const messageElement = document.createElement("div");
        messageElement.className = "topology-js-message";
        messageElement.textContent = message;
        container.appendChild(messageElement);
    }

    function destroy() {
        if (currentNetwork) {
            try {
                currentNetwork.destroy();
            } catch (error) {
                console.warn("Topology destroy error:", error);
            }
            currentNetwork = null;
        }
        currentDotNetRef = null;
    }

    function assignCleanInitialCoordinates(nodes, edges) {
        if (nodes.length <= 1) return;

        const degreeMap = new Map();
        const adjMap = new Map();

        nodes.forEach(n => {
            degreeMap.set(n.id, 0);
            adjMap.set(n.id, []);
        });

        edges.forEach(e => {
            if (degreeMap.has(e.from) && degreeMap.has(e.to)) {
                degreeMap.set(e.from, degreeMap.get(e.from) + 1);
                degreeMap.set(e.to, degreeMap.get(e.to) + 1);
                adjMap.get(e.from).push(e.to);
                adjMap.get(e.to).push(e.from);
            }
        });

        let centerNode = nodes[0];
        let maxDeg = -1;

        nodes.forEach(n => {
            const cat = getDeviceCategory(n.data?.type);
            const bonus = cat === "core" ? 500 : (cat === "switch" ? 50 : 0);
            const score = (degreeMap.get(n.id) || 0) + bonus;
            if (score > maxDeg) {
                maxDeg = score;
                centerNode = n;
            }
        });

        const positioned = new Set();
        centerNode.x = 0;
        centerNode.y = 0;
        positioned.add(centerNode.id);

        const directNeighbors = nodes.filter(n => !positioned.has(n.id) && adjMap.get(centerNode.id)?.includes(n.id));
        const otherNodes = nodes.filter(n => !positioned.has(n.id) && !adjMap.get(centerNode.id)?.includes(n.id));

        const ring1Capacity = 16;
        const ring1Nodes = directNeighbors.slice(0, ring1Capacity);
        const ring2Nodes = directNeighbors.slice(ring1Capacity).concat(otherNodes);

        const r1 = ring1Nodes.length <= 8 ? 220 : 280;
        ring1Nodes.forEach((node, idx) => {
            const angle = (2 * Math.PI * idx) / Math.max(1, ring1Nodes.length);
            node.x = Math.round(r1 * Math.cos(angle));
            node.y = Math.round(r1 * Math.sin(angle));
            positioned.add(node.id);
        });

        const r2 = 460;
        ring2Nodes.forEach((node, idx) => {
            const angle = (2 * Math.PI * idx) / Math.max(1, ring2Nodes.length) + 0.18;
            node.x = Math.round(r2 * Math.cos(angle));
            node.y = Math.round(r2 * Math.sin(angle));
            positioned.add(node.id);
        });
    }

    function renderTopologyGraph(dotNetRef, graphData) {
        const container = document.getElementById("topology-network");
        if (!container) {
            console.error("Topology container not found.");
            return;
        }

        if (!window.vis || !window.vis.Network || !window.vis.DataSet) {
            showMessage(container, "کتابخانه vis-network بارگذاری نشده است.");
            return;
        }

        if (!graphData) {
            showMessage(container, "اطلاعات نقشه شبکه دریافت نشده است.");
            return;
        }

        destroy();
        currentDotNetRef = dotNetRef;

        const rawNodes = Array.isArray(graphData.nodes) ? graphData.nodes : [];
        const rawEdges = Array.isArray(graphData.edges) ? graphData.edges : [];

        if (rawNodes.length === 0) {
            showMessage(container, "هیچ تجهیزی برای نمایش در نقشه وجود ندارد.");
            return;
        }

        const nodeIdSet = new Set();
        const nodeStatusMap = new Map();
        const nodes = [];

        rawNodes.forEach(function (node) {
            if (node.id === null || node.id === undefined) return;

            const nodeId = String(node.id);
            if (nodeIdSet.has(nodeId)) return;
            nodeIdSet.add(nodeId);

            const normalizedStatus = (node.status || "Unknown").toLowerCase();
            nodeStatusMap.set(nodeId, normalizedStatus);

            const label = node.label || nodeId;
            // اگر آیکون SVG مستقیماً از سمت C# ارسال شده بود از همان استفاده می‌شود، در غیر این صورت توسط موتور JS تولید می‌گردد
            const iconUri = node.image || getDeviceSvgDataUri(node.type, node.status, node.statusColor);
            const nodeSize = getNodeSize(node.type);

            const title = node.title || (
                "نام: " + label + "\n" +
                "نوع: " + (node.type || "نامشخص") + "\n" +
                "IP: " + (node.ipAddress || "N/A") + "\n" +
                "وضعیت: " + (node.status || "Unknown")
            );

            nodes.push({
                id: nodeId,
                label: label,
                title: title,
                shape: "image",
                image: iconUri,
                size: nodeSize,
                font: {
                    color: "#1E293B",
                    size: 11,
                    face: "Tahoma",
                    strokeWidth: 3.5,
                    strokeColor: "#FFFFFF",
                    vadjust: 4
                },
                shapeProperties: {
                    useBorderWithImage: false,
                    interpolation: false
                },
                data: {
                    type: node.type,
                    status: node.status,
                    ipAddress: node.ipAddress,
                    location: node.location,
                    latencyMs: node.latencyMs
                }
            });
        });

        const edges = [];
        const undirectedEdgeSet = new Set();

        rawEdges.forEach(function (edge) {
            const from = String(edge.from);
            const to = String(edge.to);

            if (!nodeIdSet.has(from) || !nodeIdSet.has(to) || from === to) {
                return;
            }

            const pairKey = from < to ? (from + "<->" + to) : (to + "<->" + from);
            if (undirectedEdgeSet.has(pairKey)) {
                return;
            }
            undirectedEdgeSet.add(pairKey);

            const fromStatus = nodeStatusMap.get(from);
            const toStatus = nodeStatusMap.get(to);

            const isDisconnected =
                edge.isDisconnected === true ||
                String(edge.status || "").toLowerCase() === "offline" ||
                fromStatus === "offline" ||
                toStatus === "offline";

            const rawLinkType = String(edge.linkType || edge.label || "").toLowerCase();
            const isFiber =
                rawLinkType.includes("fiber") ||
                rawLinkType.includes("فیبر") ||
                rawLinkType.includes("radio") ||
                rawLinkType.includes("ptp") ||
                rawLinkType.includes("te");

            let edgeColor = "#0EA5E9";
            let edgeHighlight = "#0284C7";
            let edgeWidth = edge.width || 2.2;
            let edgeDashes = false;

            if (isDisconnected) {
                edgeColor = "#EB3B5A";
                edgeHighlight = "#B91C1C";
                edgeWidth = 2.6;
                edgeDashes = [8, 6];
            } else if (isFiber) {
                edgeColor = "#F59E0B";
                edgeHighlight = "#D97706";
                edgeWidth = 3.4;
            }

            edges.push({
                from: from,
                to: to,
                label: edge.label || "",
                title: edge.title || (isDisconnected ? "وضعیت ارتباط: قطع (Disconnected)" : (isFiber ? "بستر: لینک رادیویی / فیبر" : "بستر: کابل شبکه (PoE)")),
                width: edgeWidth,
                dashes: edgeDashes,
                color: {
                    color: edgeColor,
                    highlight: edgeHighlight,
                    hover: edgeHighlight,
                    opacity: 0.92
                },
                font: {
                    size: 10,
                    face: "Tahoma",
                    color: isDisconnected ? "#EB3B5A" : "#475569",
                    strokeWidth: 3,
                    strokeColor: "#FFFFFF",
                    align: "top"
                },
                smooth: {
                    enabled: false
                },
                selectionWidth: 2,
                hoverWidth: 2
            });
        });

        assignCleanInitialCoordinates(nodes, edges);

        const data = {
            nodes: new window.vis.DataSet(nodes),
            edges: new window.vis.DataSet(edges)
        };

        const options = {
            autoResize: true,
            interaction: {
                hover: true,
                hoverConnectedEdges: true,
                tooltipDelay: 150,
                dragNodes: true,
                dragView: true,
                zoomView: true,
                navigationButtons: false
            },
            layout: {
                improvedLayout: true,
                randomSeed: 42
            },
            physics: {
                enabled: true,
                solver: "barnesHut",
                barnesHut: {
                    gravitationalConstant: -5200,
                    centralGravity: 0.12,
                    springLength: 190,
                    springConstant: 0.03,
                    damping: 0.45,
                    avoidOverlap: 1.0
                },
                maxVelocity: 45,
                minVelocity: 0.5,
                stabilization: {
                    enabled: true,
                    iterations: 350,
                    updateInterval: 50,
                    fit: true
                }
            }
        };

        try {
            currentNetwork = new window.vis.Network(container, data, options);

            currentNetwork.on("click", function (params) {
                if (!params.nodes || params.nodes.length === 0) return;
                const clickedId = String(params.nodes[0]);
                if (currentDotNetRef) {
                    currentDotNetRef.invokeMethodAsync("OnNodeSelectedJs", clickedId)
                        .catch(function (error) {
                            console.error("Node selection callback error:", error);
                        });
                }
            });

            const stabilizationHandler = function () {
                if (!currentNetwork) return;
                currentNetwork.off("stabilizationIterationsDone", stabilizationHandler);
                currentNetwork.fit({
                    animation: { duration: 650, easingFunction: "easeInOutQuad" }
                });
                currentNetwork.setOptions({ physics: { enabled: false } });
            };

            currentNetwork.on("stabilizationIterationsDone", stabilizationHandler);

            requestAnimationFrame(function () {
                if (currentNetwork) {
                    currentNetwork.redraw();
                    currentNetwork.fit();
                }
            });
        } catch (error) {
            console.error("Topology rendering error:", error);
            destroy();
            showMessage(container, "خطا در ساخت نقشه شبکه: " + error.message);
        }
    }

    function fitGraph() {
        if (!currentNetwork) return;
        currentNetwork.fit({ animation: { duration: 600, easingFunction: "easeInOutQuad" } });
    }

    function zoomIn() {
        if (!currentNetwork) return;
        const currentScale = currentNetwork.getScale();
        currentNetwork.moveTo({ scale: Math.min(currentScale * 1.25, 3), animation: { duration: 250 } });
    }

    function zoomOut() {
        if (!currentNetwork) return;
        const currentScale = currentNetwork.getScale();
        currentNetwork.moveTo({ scale: Math.max(currentScale / 1.25, 0.1), animation: { duration: 250 } });
    }

    async function toggleFullscreen() {
        const card = document.getElementById("topology-card");
        if (!card || !document.fullscreenEnabled) return;
        try {
            if (document.fullscreenElement === card) {
                await document.exitFullscreen();
            } else {
                await card.requestFullscreen();
            }
        } catch (error) {
            console.error("Fullscreen error:", error);
        }
    }

    document.addEventListener("click", function (event) {
        if (!(event.target instanceof Element)) return;
        const button = event.target.closest("[data-topology-action]");
        if (!button) return;
        const action = button.getAttribute("data-topology-action");
        switch (action) {
            case "fit": fitGraph(); break;
            case "zoom-in": zoomIn(); break;
            case "zoom-out": zoomOut(); break;
            case "fullscreen": toggleFullscreen(); break;
        }
    });

    document.addEventListener("fullscreenchange", function () {
        setTimeout(function () {
            if (!currentNetwork) return;
            currentNetwork.redraw();
            currentNetwork.fit({ animation: { duration: 400, easingFunction: "easeInOutQuad" } });
        }, 250);
    });

    window.networkTopologyManager = {
        renderTopologyGraph: renderTopologyGraph,
        destroy: destroy,
        fit: fitGraph,
        zoomIn: zoomIn,
        zoomOut: zoomOut,
        toggleFullscreen: toggleFullscreen
    };

})();