
const form = document.getElementById("scanForm");
const input = document.getElementById("urlInput");
const button = document.getElementById("scanBtn");
const resultBox = document.getElementById("result");
const errorBox = document.getElementById("error");

let latestReport = null;

// ERROR MESSAGE
function showError(message) {
    errorBox.textContent = message;
}

// DETAIL CARD
function makeDetail(label, value) {
    const box = document.createElement("div");
    box.className = "detail";

    const small = document.createElement("small");
    small.textContent = label;

    const strong = document.createElement("strong");
    strong.textContent = value ?? "Not available";

    box.append(small, strong);
    return box;
}

// DNS INTELLIGENCE
function renderDomainIntelligence(data) {
    const container = document.getElementById("dnsRecords");
    const status = document.getElementById("dnsStatus");

    container.replaceChildren();

    const intelligence = data.domain_intelligence || {};

    if (intelligence.error) {
        status.textContent =
            "DNS lookup unavailable: " + intelligence.error;
        return;
    }

    const records = intelligence.records || {};

    const types = [
        { name: "A", icon: "🌍", description: "IPv4 Address" },
        { name: "AAAA", icon: "🌐", description: "IPv6 Address" },
        { name: "MX", icon: "📧", description: "Mail Server" },
        { name: "NS", icon: "🧭", description: "Name Server" },
        { name: "TXT", icon: "📄", description: "Text Records" }
    ];

    let found = false;

    types.forEach(type => {
        const values = records[type.name] || [];

        const formatted = values.map(item => {
            if (typeof item === "object" && item !== null) {
                return item.priority !== undefined
                    ? `${item.priority} · ${item.server}`
                    : JSON.stringify(item);
            }

            return String(item);
        });

        if (formatted.length) found = true;

        const card = document.createElement("div");
        card.className = "dnsCard";

        const icon = document.createElement("div");
        icon.className = "dnsIcon";
        icon.textContent = type.icon;

        const name = document.createElement("div");
        name.className = "dnsName";
        name.textContent = type.name + " RECORDS";

        const description = document.createElement("small");
        description.className = "scoreText";
        description.textContent = type.description;

        const value = document.createElement("div");
        value.className = "dnsValue";
        value.textContent = formatted.length
            ? formatted.slice(0, 5).join(" | ")
            : "No records found";

        card.append(icon, name, description, value);

        if (formatted.length) {
            const copy = document.createElement("button");
            copy.className = "copyDns";
            copy.type = "button";
            copy.textContent = "📋 Copy " + type.name;

            copy.addEventListener("click", async () => {
                try {
                    await navigator.clipboard.writeText(
                        formatted.join("\n")
                    );

                    copy.textContent = "✓ Copied!";
                } catch {
                    status.textContent = "Clipboard unavailable.";
                }
            });

            card.appendChild(copy);
        }

        container.appendChild(card);
    });

    status.textContent = found
        ? "✓ DNS records retrieved. Records alone do not establish domain safety."
        : "No DNS records returned.";
}

// FINDINGS HELPER
function getFindings(data) {
    if (Array.isArray(data.findings)) {
        return data.findings;
    }

    return (data.issues || []).map(message => ({
        message,
        severity: "medium"
    }));
}

// RENDER SCAN RESULT
function renderResult(data) {
    latestReport = data;

    renderDomainIntelligence(data);

    const score = Math.max(
        0,
        Math.min(100, Number(data.risk_score) || 0)
    );

    const level = String(data.risk_level || "Low").toLowerCase();

    const safeLevel = ["low", "medium", "high"].includes(level)
        ? level
        : "low";

    document.getElementById("scoreNumber").textContent = score;

    const color = safeLevel === "high"
        ? "#ff647c"
        : safeLevel === "medium"
            ? "#ffc66d"
            : "#43e0b0";

    document.getElementById("scoreCircle").style.background =
        `conic-gradient(${color} ${score * 3.6}deg,#26394c 0deg)`;

    const badge = document.getElementById("riskBadge");
    badge.className = "badge " + safeLevel;
    badge.textContent = safeLevel.toUpperCase() + " RISK";

    document.getElementById("riskTitle").textContent =
        safeLevel === "high"
            ? "⚠️ High risk indicators detected"
            : safeLevel === "medium"
                ? "⚡ Some warning signs detected"
                : "✓ Few warning signs detected";

    document.getElementById("riskDescription").textContent =
        "Risk score: " + score +
        "/100. Higher scores indicate more warning signs.";

    // URL DETAILS
    const details = data.details || {};
    const grid = document.getElementById("detailsGrid");

    grid.replaceChildren();

    [
        ["🖥 Hostname", details.hostname],
        ["🔐 Protocol", details.protocol],
        ["🚪 Port", details.port],
        ["📁 Path", details.path],
        ["🔎 Query string", details.query_present ? "Present" : "Not present"],
        ["# Fragment", details.fragment_present ? "Present" : "Not present"]
    ].forEach(([label, value]) => {
        grid.appendChild(makeDetail(label, value));
    });

    // SECURITY FINDINGS
    const list = document.getElementById("findingsList");
    list.replaceChildren();

    const findings = getFindings(data);

    if (!findings.length) {
        const safe = document.createElement("div");
        safe.className = "finding";
        safe.textContent =
            "✓ No suspicious indicators detected by this scanner.";

        list.appendChild(safe);
    }

    findings.forEach(item => {
        const row = document.createElement("div");
        row.className = "finding";

        const message = document.createElement("span");
        message.textContent = item.message || "Finding";

        const severity = document.createElement("span");

        const raw = String(item.severity || "medium").toLowerCase();

        const safeSeverity = ["high", "medium", "low"].includes(raw)
            ? raw
            : "medium";

        severity.className = "severity " + safeSeverity;
        severity.textContent = safeSeverity;

        row.append(message, severity);
        list.appendChild(row);
    });

    resultBox.classList.remove("hidden");

    saveHistory(data);
}

// SCAN URL
async function scanUrl(url) {
    showError("");
    resultBox.classList.add("hidden");

    button.disabled = true;
    button.textContent = "Scanning...";

    try {
        const response = await fetch("/scan", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({ url })
        });

        const data = await response.json();

        if (!response.ok) {
            throw new Error(
                data.error || "Unable to analyze this URL."
            );
        }

        renderResult(data);

    } catch (error) {
        showError(error.message || "Server connection failed.");

    } finally {
        button.disabled = false;
        button.textContent = "🔍 Analyze URL →";
    }
}

// FORM SUBMISSION
form.addEventListener("submit", event => {
    event.preventDefault();

    const url = input.value.trim();

    if (!url) {
        showError("Please enter a URL first.");
        return;
    }

    scanUrl(url);
});

// HISTORY STORAGE
function getHistory() {
    try {
        const history = JSON.parse(
            localStorage.getItem("linksentry_history") || "[]"
        );

        return Array.isArray(history) ? history : [];

    } catch {
        return [];
    }
}

// SAVE HISTORY
function saveHistory(data) {
    const history = getHistory();

    history.unshift({
        url: data.url,
        score: data.risk_score,
        level: data.risk_level,
        time: new Date().toLocaleString()
    });

    localStorage.setItem(
        "linksentry_history",
        JSON.stringify(history.slice(0, 8))
    );

    renderHistory();
}

// DASHBOARD STATISTICS
function updateDashboardStats(history) {
    const total = history.length;

    const high = history.filter(item =>
        String(item.level || "").toLowerCase() === "high"
    ).length;

    const medium = history.filter(item =>
        String(item.level || "").toLowerCase() === "medium"
    ).length;

    const low = history.filter(item =>
        String(item.level || "").toLowerCase() === "low"
    ).length;

    const scores = history
        .map(item => Number(item.score))
        .filter(score => Number.isFinite(score));

    const average = scores.length
        ? Math.round(
            scores.reduce((sum, score) => sum + score, 0) /
            scores.length
        )
        : 0;

    // STAT CARDS
    document.getElementById("totalScans").textContent = total;
    document.getElementById("highRiskScans").textContent = high;
    document.getElementById("averageScore").textContent = average;

    // RISK DISTRIBUTION
    const maxCount = Math.max(low, medium, high, 1);

    document.getElementById("lowBar").style.width =
        Math.max(4, (low / maxCount) * 100) + "px";

    document.getElementById("mediumBar").style.width =
        Math.max(4, (medium / maxCount) * 100) + "px";

    document.getElementById("highBar").style.width =
        Math.max(4, (high / maxCount) * 100) + "px";

    document.getElementById("chartSummary").textContent =
        total === 0
            ? "No scan data available yet. Start by analyzing a URL."
            : `${low} low · ${medium} medium · ${high} high risk results in recent history.`;
}

// RENDER HISTORY
function renderHistory() {
    const list = document.getElementById("historyList");

    list.replaceChildren();

    const history = getHistory();

    // UPDATE DASHBOARD AUTOMATICALLY
    updateDashboardStats(history);

    if (!history.length) {
        const empty = document.createElement("p");
        empty.className = "scoreText";
        empty.textContent = "Your recent scans will appear here.";

        list.appendChild(empty);
        return;
    }

    history.forEach(item => {
        const row = document.createElement("div");
        row.className = "historyItem";

        const url = document.createElement("span");
        url.className = "historyUrl";
        url.textContent = item.url;
        url.title = "Scan this URL again";

        url.addEventListener("click", () => {
            input.value = item.url;
            input.focus();
        });

        const score = document.createElement("strong");
        score.textContent =
            `${item.level} · ${item.score}/100`;

        row.append(url, score);
        list.appendChild(row);
    });
}

// CLEAR HISTORY
document.getElementById("clearHistory").addEventListener("click", () => {
    localStorage.removeItem("linksentry_history");
    renderHistory();
});

// NEW SCAN
document.getElementById("newScanBtn").addEventListener("click", () => {
    input.value = "";
    resultBox.classList.add("hidden");
    showError("");
    input.focus();
});

// BUILD SECURITY REPORT
function buildReport() {
    if (!latestReport) return "";

    const findings = getFindings(latestReport);

    return [
        "LINKSENTRY SECURITY REPORT",
        "==========================",
        "URL: " + latestReport.url,
        "Risk Score: " + latestReport.risk_score + "/100",
        "Risk Level: " + latestReport.risk_level,
        "",
        "SECURITY FINDINGS",
        ...findings.map(item =>
            "- [" + (item.severity || "medium") + "] " +
            (item.message || "Finding")
        ),
        "",
        "DOMAIN INTELLIGENCE",
        JSON.stringify(
            latestReport.domain_intelligence || {},
            null,
            2
        ),
        "",
        "Note: Indicators are not a guarantee of safety."
    ].join("\n");
}

// COPY REPORT
document.getElementById("copyBtn").addEventListener("click", async () => {
    if (!latestReport) return;

    try {
        await navigator.clipboard.writeText(buildReport());

        const btn = document.getElementById("copyBtn");
        btn.textContent = "✓ Copied!";

        setTimeout(() => {
            btn.textContent = "📋 Copy Report";
        }, 1500);

    } catch {
        showError("Clipboard access unavailable.");
    }
});

// DOWNLOAD REPORT
document.getElementById("downloadBtn").addEventListener("click", () => {
    if (!latestReport) return;

    const blob = new Blob(
        [buildReport()],
        { type: "text/plain" }
    );

    const url = URL.createObjectURL(blob);

    const link = document.createElement("a");
    link.href = url;
    link.download = "linksentry-security-report.txt";

    document.body.appendChild(link);
    link.click();
    link.remove();

    URL.revokeObjectURL(url);
});

// INITIAL DASHBOARD LOAD
renderHistory();
