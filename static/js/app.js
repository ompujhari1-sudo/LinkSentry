
const form = document.getElementById("scanForm");
const input = document.getElementById("urlInput");
const button = document.getElementById("scanBtn");
const resultBox = document.getElementById("result");
const errorBox = document.getElementById("error");

let latestReport = null;

function showError(message) {
    errorBox.textContent = message;
}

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

function renderDomainIntelligence(data) {
    const container = document.getElementById("dnsRecords");
    const status = document.getElementById("dnsStatus");

    container.replaceChildren();

    const intelligence = data.domain_intelligence || {};

    if (intelligence.error) {
        status.textContent = "DNS lookup unavailable: " + intelligence.error;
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
                    await navigator.clipboard.writeText(formatted.join("\n"));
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

function renderResult(data) {
    latestReport = data;
    renderDomainIntelligence(data);

    const score = Math.max(0, Math.min(100, Number(data.risk_score) || 0));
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
        "Risk score: " + score + "/100. Higher scores indicate more warning signs.";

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

    const list = document.getElementById("findingsList");
    list.replaceChildren();

    const findings = data.findings || (data.issues || []).map(message => ({
        message,
        severity: "medium"
    }));

    if (!findings.length) {
        const safe = document.createElement("div");
        safe.className = "finding";
        safe.textContent = "✓ No suspicious indicators detected by this scanner.";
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

async function scanUrl(url) {
    showError("");
    resultBox.classList.add("hidden");

    button.disabled = true;
    button.textContent = "Scanning...";

    try {
        const response = await fetch("/scan", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ url })
        });

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.error || "Unable to analyze this URL.");
        }

        renderResult(data);

    } catch (error) {
        showError(error.message || "Server connection failed.");

    } finally {
        button.disabled = false;
        button.textContent = "🔍 Analyze URL →";
    }
}

form.addEventListener("submit", event => {
    event.preventDefault();

    const url = input.value.trim();

    if (!url) {
        showError("Please enter a URL first.");
        return;
    }

    scanUrl(url);
});

function getHistory() {
    try {
        return JSON.parse(localStorage.getItem("linksentry_history") || "[]");
    } catch {
        return [];
    }
}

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

function renderHistory() {
    const list = document.getElementById("historyList");
    list.replaceChildren();

    const history = getHistory();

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
        score.textContent = `${item.level} · ${item.score}/100`;

        row.append(url, score);
        list.appendChild(row);
    });
}

document.getElementById("clearHistory").addEventListener("click", () => {
    localStorage.removeItem("linksentry_history");
    renderHistory();
});

document.getElementById("newScanBtn").addEventListener("click", () => {
    input.value = "";
    resultBox.classList.add("hidden");
    input.focus();
});

function buildReport() {
    if (!latestReport) return "";

    return [
        "LINKSENTRY SECURITY REPORT",
        "==========================",
        "URL: " + latestReport.url,
        "Risk Score: " + latestReport.risk_score + "/100",
        "Risk Level: " + latestReport.risk_level,
        "",
        "SECURITY FINDINGS",
        ...(latestReport.issues || []).map(x => "- " + x),
        "",
        "DOMAIN INTELLIGENCE",
        JSON.stringify(latestReport.domain_intelligence || {}, null, 2),
        "",
        "Note: Indicators are not a guarantee of safety."
    ].join("\n");
}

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

document.getElementById("downloadBtn").addEventListener("click", () => {
    if (!latestReport) return;

    const blob = new Blob([buildReport()], { type: "text/plain" });
    const url = URL.createObjectURL(blob);

    const link = document.createElement("a");
    link.href = url;
    link.download = "linksentry-security-report.txt";
    link.click();

    URL.revokeObjectURL(url);
});

renderHistory();
