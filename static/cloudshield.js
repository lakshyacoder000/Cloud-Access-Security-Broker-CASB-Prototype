
/* CLOUDSHIELD AI - SOC DASHBOARD */

(() => {

    "use strict";

    const $ = id => document.getElementById(id);

    let activeRole = null;
    let activeUser = null;

    function make(tag, cls, text) {
        const node = document.createElement(tag);

        if (cls) node.className = cls;
        if (text !== undefined) node.textContent = text;

        return node;
    }

    function findSection(id, headingText) {

        const node = $(id);

        if (node) {
            const card = node.closest(".card");

            if (card) return card;
        }

        return [...document.querySelectorAll(".card")]
            .find(card => {

                const heading = card.querySelector("h2");

                return heading &&
                    heading.textContent.trim()
                        .toLowerCase() ===
                    headingText.toLowerCase();
            });
    }

    function section(id, headingText, newId, newTitle) {

        const card = findSection(id, headingText);

        if (!card) return null;

        if (!card.id) card.id = newId;

        const heading = card.querySelector("h2");

        if (heading && newTitle) {
            heading.textContent = newTitle;
        }

        return card;
    }

    function addLink(parent, title, href, icon, adminOnly) {

        const link = make("a", "cs-link");

        link.href = href;

        link.append(
            make("span", "cs-link-icon", icon),
            make("span", "", title)
        );

        if (adminOnly) {
            link.dataset.adminOnly = "yes";
            link.classList.add("hidden");
        }

        link.addEventListener("click", event => {

            if (href.startsWith("#")) {

                const target = $(href.slice(1));

                if (target) {

                    event.preventDefault();

                    target.scrollIntoView({
                        behavior: "smooth",
                        block: "start"
                    });

                    document.querySelectorAll(".cs-link")
                        .forEach(item => {
                            item.classList.remove("active");
                        });

                    link.classList.add("active");
                }
            }

            $("csSidebar")?.classList.remove("cs-open");
        });

        parent.appendChild(link);
    }

    function buildSidebar(sections) {

        const sidebar = make(
            "aside",
            "cs-sidebar hidden"
        );

        sidebar.id = "csSidebar";

        sidebar.innerHTML = `
            <div class="cs-brand">
                <div class="cs-logo">🛡</div>
                <div class="cs-brand-title">
                    CloudShield AI
                </div>
                <div class="cs-brand-subtitle">
                    Cloud Security Operations
                </div>
            </div>
            <div class="cs-nav-label">WORKSPACE</div>
        `;

        addLink(
            sidebar, "Overview",
            "#csOverview", "▦", false
        );

        if (sections.files) {
            addLink(
                sidebar, "Cloud Files",
                "#" + sections.files.id, "▤", false
            );
        }

        if (sections.upload) {
            addLink(
                sidebar, "Text Upload",
                "#" + sections.upload.id, "↑", false
            );
        }

        addLink(
            sidebar, "Advanced DLP",
            "/dlp-dashboard", "▣", false
        );

        if (sections.simulator) {
            addLink(
                sidebar, "Security Lab",
                "#" + sections.simulator.id, "⚡", false
            );
        }

        const label = make(
            "div",
            "cs-nav-label hidden",
            "SECURITY OPERATIONS"
        );

        label.dataset.adminOnly = "yes";

        sidebar.appendChild(label);

        addLink(
            sidebar, "AI Intelligence",
            "/ai-dashboard", "◎", true
        );

        addLink(sidebar, "Incident Response", "/incident-dashboard", "!", true);
        addLink(sidebar, "Security Reports", "/report-dashboard", "▤", true);
        const links = [
            ["Cloud Posture", sections.posture, "☁"],
            ["Compliance", sections.compliance, "✓"],
            ["Security Alerts", sections.alerts, "⚠"],
            ["Audit Logs", sections.audit, "≡"]
        ];

        links.forEach(([title, target, icon]) => {

            if (target) {
                addLink(
                    sidebar,
                    title,
                    "#" + target.id,
                    icon,
                    true
                );
            }
        });

        const footer = make("div", "cs-sidebar-footer");

        footer.innerHTML = `
            <div class="cs-online">
                ● Local security environment
            </div>
            <div id="csSessionInfo"
                 style="margin-top:12px"></div>
            <div style="margin-top:10px">
                Final Year Capstone
            </div>
            <div>CloudShield AI v2.0</div>
        `;

        sidebar.appendChild(footer);

        document.body.prepend(sidebar);
    }

    function addSearch(card, target, selector, placeholder) {

        if (!card || !target) return;

        const input = make("input", "cs-search");

        input.type = "search";
        input.placeholder = placeholder;
        input.setAttribute("aria-label", placeholder);

        function filter() {

            const query = input.value.toLowerCase().trim();

            target.querySelectorAll(selector)
                .forEach(item => {

                    if (item.querySelector("th")) return;

                    item.hidden = !item.textContent
                        .toLowerCase()
                        .includes(query);
                });
        }

        input.addEventListener("input", filter);

        const heading = card.querySelector("h2");

        if (heading) {
            heading.after(input);
        } else {
            card.prepend(input);
        }

        new MutationObserver(filter).observe(target, {
            childList: true,
            subtree: true
        });
    }

    function buildCharts(card) {

        if (!card) return;

        const analytics = make("div", "cs-analytics");

        analytics.innerHTML = `
            <div class="cs-chart">
                <h3>Security Event Distribution</h3>

                <div class="cs-donut" id="csDonut">
                    <div class="cs-donut-inner">
                        <strong id="csTotal">—</strong>
                        <small>LOGGED DECISIONS</small>
                    </div>
                </div>

                <div class="cs-legend" id="csLegend">
                    Waiting for security statistics
                </div>
            </div>

            <div class="cs-chart">
                <h3>Cloud File Security</h3>
                <div id="csBars"></div>
                <p class="mut">
                    Based on current CASB statistics.
                </p>
            </div>
        `;

        card.appendChild(analytics);
    }

    function updateCharts() {

        if (activeRole !== "admin") return;

        const stats = $("stats") ||
            document.querySelector(".stats");

        if (!stats) return;

        const values = {};

        stats.querySelectorAll(".stat").forEach(card => {

            const label = card.querySelector("span")
                ?.textContent.trim().toLowerCase();

            const raw = card.querySelector("b")
                ?.textContent.trim().replace(/,/g, "");

            const value = Number(raw);

            if (!label || !Number.isFinite(value)) return;

            values[label] = value;

            if (label === "allowed") {
                card.classList.add("cs-green");
            }

            if (label === "blocked") {
                card.classList.add("cs-red");
            }

            if (label === "alerts" ||
                label === "public links") {
                card.classList.add("cs-orange");
            }

            if (label === "confidential") {
                card.classList.add("cs-purple");
            }
        });

        if (!("allowed" in values) ||
            !("blocked" in values)) return;

        const allowed = values.allowed;
        const blocked = values.blocked;
        const total = allowed + blocked;
        const percent = total ? allowed / total * 100 : 0;

        if ($("csTotal")) {
            $("csTotal").textContent = total;
        }

        if ($("csDonut")) {
            $("csDonut").style.background = total
                ? `conic-gradient(
                    #22c55e 0% ${percent}%,
                    #ef4444 ${percent}% 100%
                  )`
                : "#263449";
        }

        if ($("csLegend")) {

            $("csLegend").replaceChildren();

            const green = make(
                "span", "", "● Allowed: " + allowed
            );

            green.style.color = "#22c55e";

            const red = make(
                "span", "", "● Blocked: " + blocked
            );

            red.style.color = "#f87171";

            $("csLegend").append(
                green,
                document.createTextNode("    "),
                red
            );
        }

        const bars = $("csBars");

        if (!bars) return;

        bars.replaceChildren();

        const files = values.files || 0;

        const data = [
            ["Stored files", values.files || 0, "#38bdf8"],
            ["Confidential files",
                values.confidential || 0, "#a78bfa"],
            ["Public links",
                values["public links"] || 0, "#f59e0b"]
        ];

        data.forEach(([title, value, color]) => {

            const label = make("div", "cs-bar-label");

            label.append(
                make("span", "", title),
                make("strong", "", value)
            );

            const track = make("div", "cs-track");
            const fill = make("div", "cs-fill");

            fill.style.background = color;
            fill.style.width = (
                files ? Math.min(100, value / files * 100) : 0
            ) + "%";

            track.appendChild(fill);
            bars.append(label, track);
        });
    }

    async function updateSession() {

        let user = null;
        let role = null;

        try {

            const response = await fetch("/api/me", {
                credentials: "same-origin",
                cache: "no-store"
            });

            if (response.ok) {

                const data = await response.json();

                if (data.role &&
                    ["admin", "employee", "external"]
                        .includes(data.role)) {

                    user = data.user || data.username;
                    role = data.role;
                }
            }

        } catch (error) {
            console.warn("Session check unavailable", error);
        }

        activeUser = user;
        activeRole = role;

        const authenticated = Boolean(role);

        document.body.classList.toggle(
            "cs-authenticated",
            authenticated
        );

        $("csSidebar")?.classList.toggle(
            "hidden",
            !authenticated
        );

        $("csMenuButton")?.classList.toggle(
            "hidden",
            !authenticated
        );

        document.querySelectorAll("[data-admin-only]")
            .forEach(node => {

                node.classList.toggle(
                    "hidden",
                    role !== "admin"
                );
            });

        if ($("csSessionInfo")) {

            $("csSessionInfo").textContent = role
                ? (user || "Signed in") + " · " + role
                : "Not authenticated";
        }

        if ($("csIntro")) {
            $("csIntro").hidden = !authenticated;
        }

        if (role === "admin") updateCharts();
    }

    function initialize() {

        if ($("csSidebar")) return;

        document.title =
            "CloudShield AI | Security Operations";

        const header = document.querySelector("header");

        if (header) {

            const heading = header.querySelector("h1");

            if (heading) {
                heading.textContent = "CloudShield AI";
            }

            const subtitle = header.querySelector("small");

            if (subtitle) {
                subtitle.textContent =
                    "Intelligent Cloud Security Operations";
            }
        }

        const sections = {

            upload: section(
                "fcontent", "Upload a file to the cloud",
                "csUpload", "Secure Text Upload"
            ),

            files: section(
                "files", "Files I can access",
                "csFiles", "Cloud File Management"
            ),

            simulator: section(
                "simMsg", "Attack simulator",
                "csSimulator", "Security Testing Laboratory"
            ),

            metrics: section(
                "stats", "Security dashboard",
                "csMetrics", "Live Security Metrics"
            ),

            posture: section(
                "scan", "Cloud posture scan",
                "csPosture", "Cloud Posture Assessment"
            ),

            compliance: section(
                "comp", "Compliance",
                "csCompliance", "Security Compliance"
            ),

            alerts: section(
                "alerts", "Alerts",
                "csAlerts", "Security Incident Timeline"
            ),

            audit: section(
                "logs", "Audit log",
                "csAudit", "Security Audit Logs"
            )
        };

        const app = $("app") ||
            document.querySelector("main");

        if (!app) {
            console.warn("CASB content area not found");
            return;
        }

        /*
         * Move only the existing administrator container
         * when it is already a direct child of the app.
         * Existing controls and event handlers are retained.
         */

        const admin = $("admin");

        if (admin && admin.parentElement === app) {
            app.prepend(admin);
        }

        const intro = make("div", "cs-intro");

        intro.id = "csIntro";
        intro.hidden = true;

        intro.innerHTML = `
            <h2 id="csOverview">Security Overview</h2>
            <p>
                Monitor cloud activity, protect sensitive
                data and enforce security policies.
            </p>
        `;

        app.prepend(intro);

        buildSidebar(sections);
        buildCharts(sections.metrics);

        addSearch(
            sections.files,
            $("files") || sections.files,
            ".file",
            "Search files by name, owner or classification..."
        );

        addSearch(
            sections.audit,
            $("logs") || sections.audit,
            "tr",
            "Search logs by user, action or result..."
        );

        if (sections.simulator) {

            const description =
                sections.simulator.querySelector(".mut");

            if (description) {
                description.textContent =
                    "Run controlled local security tests " +
                    "to demonstrate detection and enforcement.";
            }
        }

        const toggle = make(
            "button",
            "cs-menu-button hidden",
            "☰ Menu"
        );

        toggle.id = "csMenuButton";
        toggle.type = "button";

        toggle.addEventListener("click", () => {
            $("csSidebar")?.classList.toggle("cs-open");
        });

        header?.prepend(toggle);

        app.appendChild(
            make(
                "footer",
                "cs-footer",
                "CloudShield AI • Academic CASB Prototype"
            )
        );

        const stats = $("stats") ||
            document.querySelector(".stats");

        if (stats) {

            new MutationObserver(updateCharts)
                .observe(stats, {
                    childList: true,
                    subtree: true,
                    characterData: true
                });
        }

        /*
         * Check authentication without changing the original
         * login, logout or administrator authorization logic.
         */

        const identity = $("whoTxt");

        if (identity) {

            new MutationObserver(updateSession)
                .observe(identity, {
                    childList: true,
                    subtree: true,
                    characterData: true
                });
        }

        updateSession();

        setInterval(updateSession, 4000);

        console.info(
            "CloudShield AI SOC dashboard initialized"
        );
    }

    if (document.readyState === "loading") {
        document.addEventListener(
            "DOMContentLoaded", initialize
        );
    } else {
        initialize();
    }

})();

