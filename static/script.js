
function togglePasswordVisibility() {
    const password = document.getElementById("password");
    const button = document.getElementById("togglePassword");

    if (password.type === "password") {
        password.type = "text";
        button.textContent = "🙈";
    } else {
        password.type = "password";
        button.textContent = "👁";
    }
}

function detectPatterns(password) {
    const patterns = [];

    if (/(.)\1{2,}/.test(password)) {
        patterns.push("Repeated characters detected");
    }

    if (/(0123|1234|2345|3456|4567|5678|6789)/.test(password)) {
        patterns.push("Sequential numbers detected");
    }

    if (/^(password|admin|welcome|qwerty)/i.test(password)) {
        patterns.push("Common password pattern detected");
    }

    return patterns;
}

function getChecks(password) {
    return {
        "Minimum 12 characters": password.length >= 12,
        "Uppercase letter": /[A-Z]/.test(password),
        "Lowercase letter": /[a-z]/.test(password),
        "At least 2 numbers": (password.match(/[0-9]/g) || []).length >= 2,
        "At least 2 special characters": (password.match(/[^A-Za-z0-9\s]/g) || []).length >= 2,
        "No spaces": !/\s/.test(password)
    };
}

function getSuggestions(checks, patterns, leaked) {
    const suggestions = [];

    if (!checks["Minimum 12 characters"])
        suggestions.push("Use at least 12 characters.");

    if (!checks["Uppercase letter"])
        suggestions.push("Add at least one uppercase letter (A-Z).");

    if (!checks["Lowercase letter"])
        suggestions.push("Add at least one lowercase letter (a-z).");

    if (!checks["At least 2 numbers"])
        suggestions.push("Add at least 2 numbers.");

    if (!checks["At least 2 special characters"])
        suggestions.push("Add at least 2 special characters.");

    if (!checks["No spaces"])
        suggestions.push("Remove spaces.");

    if (patterns.length > 0)
        suggestions.push("Avoid repeated characters and predictable sequences.");

    if (leaked)
        suggestions.push("Do not use this password. Choose a completely different one.");

    return suggestions;
}

async function checkBreach(password) {
    try {
        const buffer = await crypto.subtle.digest(
            "SHA-1",
            new TextEncoder().encode(password)
        );

        const hash = Array.from(new Uint8Array(buffer))
            .map(byte => byte.toString(16).padStart(2, "0"))
            .join("")
            .toUpperCase();

        const prefix = hash.substring(0, 5);
        const suffix = hash.substring(5);

        const response = await fetch(
            "https://api.pwnedpasswords.com/range/" + prefix,
            { headers: { "Add-Padding": "true" } }
        );

        if (!response.ok) throw new Error("Breach service unavailable");

        const results = await response.text();

        const match = results.split("\n").find(line =>
            line.split(":")[0].trim() === suffix
        );

        return match
            ? { status: "Leaked", count: Number(match.split(":")[1].trim()) }
            : { status: "Not Found", count: 0 };

    } catch {
        return { status: "Unavailable", count: 0 };
    }
}

function displayList(id, items, emptyMessage) {
    const list = document.getElementById(id);
    list.replaceChildren();

    if (items.length === 0) {
        const li = document.createElement("li");
        li.textContent = emptyMessage;
        list.appendChild(li);
        return;
    }

    items.forEach(item => {
        const li = document.createElement("li");
        li.textContent = item;
        list.appendChild(li);
    });
}

async function checkPassword() {
    const password = document.getElementById("password").value;
    const resultBox = document.getElementById("result");
    const breachBox = document.getElementById("breachResult");

    if (!password) {
        alert("Please enter a test password.");
        return;
    }

    resultBox.hidden = false;
    breachBox.className = "breach-unknown";
    breachBox.textContent = "Checking known data breaches...";

    try {
        const checks = getChecks(password);
        const patterns = detectPatterns(password);
        const breach = await checkBreach(password);

        const z = typeof zxcvbn === "function"
            ? zxcvbn(password)
            : null;

        const score = z ? z.score : 0;
        const entropy = z ? z.guesses_log10 * Math.log2(10) : 0;

        const strengths = [
            "Very Weak",
            "Weak",
            "Fair",
            "Strong",
            "Very Strong"
        ];

        const failed = Object.values(checks).filter(v => !v).length;
        const leaked = breach.status === "Leaked";

        let finalScore = Math.max(0, score - (failed >= 4 ? 2 : failed >= 2 ? 1 : 0));

        if (leaked) finalScore = 0;

        document.getElementById("strength").textContent =
            leaked ? "Compromised Password" : strengths[finalScore];

        document.getElementById("score").textContent =
            "Security Score: " + finalScore + " / 4";

        document.getElementById("entropy").textContent =
            entropy.toFixed(2);

        document.getElementById("crackTime").textContent =
            z ? z.crack_times_display.offline_slow_hashing_1e4_per_second : "Unknown";

        if (breach.status === "Leaked") {
            breachBox.className = "breach-warning";
            breachBox.textContent =
                "⚠ PASSWORD LEAKED — Found " +
                breach.count.toLocaleString() +
                " times in known breach records. Do not use it.";
        } else if (breach.status === "Not Found") {
            breachBox.className = "breach-safe";
            breachBox.textContent =
                "✓ NO KNOWN BREACH FOUND — No match in the database checked. This does not guarantee safety.";
        } else {
            breachBox.className = "breach-unknown";
            breachBox.textContent =
                "! BREACH CHECK UNAVAILABLE — Please try again later.";
        }

        const checkItems = Object.entries(checks).map(([name, passed]) =>
            (passed ? "✓ " : "✗ ") + name
        );

        displayList("checks", checkItems, "No checks available.");
        displayList("patterns", patterns, "No common patterns detected.");

        const suggestions = getSuggestions(checks, patterns, leaked);

        displayList(
            "suggestions",
            suggestions,
            "All current checks passed!"
        );

        resultBox.scrollIntoView({
            behavior: "smooth",
            block: "start"
        });

    } catch (error) {
        breachBox.className = "breach-unknown";
        breachBox.textContent = "Analysis error: " + error.message;
    }
}
