
function togglePasswordVisibility() {
    const password = document.getElementById("password");
    const button = document.getElementById("togglePassword");

    if (password.type === "password") {
        password.type = "text";
        button.textContent = "🙈";
        button.setAttribute("aria-label", "Hide password");
    } else {
        password.type = "password";
        button.textContent = "👁";
        button.setAttribute("aria-label", "Show password");
    }
}

// Detect predictable password patterns
function detectPatterns(password) {
    const patterns = [];

    if (/(.)\1{2,}/.test(password)) {
        patterns.push("Repeated characters detected.");
    }

    if (/(0123|1234|2345|3456|4567|5678|6789|9876|8765)/.test(password)) {
        patterns.push("Sequential numbers detected.");
    }

    if (/^(password|admin|welcome|qwerty)/i.test(password)) {
        patterns.push("Common password pattern detected.");
    }

    if (/^(123456|123456789|qwerty|abc123)/i.test(password)) {
        patterns.push("Predictable password detected.");
    }

    return [...new Set(patterns)];
}

// Security requirements
function getChecks(password) {
    return {
        "Minimum 12 characters": password.length >= 12,
        "Uppercase letter (A-Z)": /[A-Z]/.test(password),
        "Lowercase letter (a-z)": /[a-z]/.test(password),
        "At least 2 numbers": (password.match(/[0-9]/g) || []).length >= 2,
        "At least 2 special characters": (password.match(/[^A-Za-z0-9\s]/g) || []).length >= 2,
        "No spaces": !/\s/.test(password)
    };
}

// Generate recommendations
function getSuggestions(checks, patterns, leaked, zxcvbnScore) {
    const suggestions = [];

    if (!checks["Minimum 12 characters"]) {
        suggestions.push("Increase your password length to at least 12 characters.");
    }

    if (!checks["Uppercase letter (A-Z)"]) {
        suggestions.push("Add at least one uppercase letter (A-Z).");
    }

    if (!checks["Lowercase letter (a-z)"]) {
        suggestions.push("Add at least one lowercase letter (a-z).");
    }

    if (!checks["At least 2 numbers"]) {
        suggestions.push("Include at least two numbers (0-9).");
    }

    if (!checks["At least 2 special characters"]) {
        suggestions.push("Include at least two special characters, such as @, #, or !.");
    }

    if (!checks["No spaces"]) {
        suggestions.push("Remove spaces from your password.");
    }

    if (patterns.length > 0) {
        suggestions.push("Avoid repeated characters, common words, and predictable sequences.");
    }

    if (zxcvbnScore < 3) {
        suggestions.push("Use a longer, unpredictable passphrase instead of a familiar pattern.");
    }

    if (leaked) {
        suggestions.push("This password appears in known breach records. Do not reuse it; choose a completely different password.");
    }

    return [...new Set(suggestions)];
}

// Check known password breach records
// Uses the Have I Been Pwned range API and k-anonymity.
async function checkBreach(password) {
    try {
        if (!window.crypto || !window.crypto.subtle) {
            throw new Error("Secure hashing is unavailable.");
        }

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

        const controller = new AbortController();
        const timeout = setTimeout(() => controller.abort(), 12000);

        try {
            const response = await fetch(
                "https://api.pwnedpasswords.com/range/" + prefix,
                {
                    headers: {
                        "Add-Padding": "true"
                    },
                    signal: controller.signal
                }
            );

            if (!response.ok) {
                throw new Error("Breach service unavailable.");
            }

            const results = await response.text();

            const match = results.split(/\r?\n/).find(line => {
                return line.split(":")[0].trim().toUpperCase() === suffix;
            });

            if (match) {
                return {
                    status: "Leaked",
                    count: Number(match.split(":")[1].trim())
                };
            }

            return {
                status: "Not Found",
                count: 0
            };

        } finally {
            clearTimeout(timeout);
        }

    } catch (error) {
        return {
            status: "Unavailable",
            count: 0
        };
    }
}

// Display lists safely
function displayList(id, items, emptyMessage) {
    const list = document.getElementById(id);

    if (!list) return;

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

// Calculate a security score out of 4
function calculateFinalScore(zxcvbnScore, failedChecks, patterns, leaked) {
    if (leaked) return 0;

    let score = zxcvbnScore;

    if (failedChecks >= 4) {
        score -= 2;
    } else if (failedChecks >= 2) {
        score -= 1;
    }

    if (patterns.length >= 2) {
        score -= 1;
    }

    return Math.max(0, Math.min(4, score));
}

// Update strength color
function updateStrengthColor(score, leaked) {
    const strength = document.getElementById("strength");

    if (leaked) {
        strength.style.color = "#ff5e78";
    } else if (score <= 1) {
        strength.style.color = "#ff5e78";
    } else if (score === 2) {
        strength.style.color = "#f6bd4a";
    } else {
        strength.style.color = "#22c993";
    }
}

// Main analyzer
let analysisRunning = false;

async function checkPassword() {
    if (analysisRunning) return;

    const passwordInput = document.getElementById("password");
    const resultBox = document.getElementById("result");
    const breachBox = document.getElementById("breachResult");
    const analyzeButton = document.querySelector(".analyze-btn");

    const password = passwordInput.value;

    if (!password) {
        alert("Please enter a dummy test password.");
        passwordInput.focus();
        return;
    }

    if (password.length > 256) {
        alert("Please use a test password of 256 characters or fewer.");
        return;
    }

    analysisRunning = true;

    resultBox.hidden = false;

    if (analyzeButton) {
        analyzeButton.disabled = true;
        analyzeButton.textContent = "Analyzing...";
    }

    breachBox.className = "breach-unknown";
    breachBox.textContent = "Checking known password breach records...";

    try {
        // Run security checks
        const checks = getChecks(password);
        const patterns = detectPatterns(password);

        // Estimate password strength
        const z = typeof zxcvbn === "function"
            ? zxcvbn(password)
            : null;

        const zxcvbnScore = z ? z.score : 0;
        const entropy = z
            ? z.guesses_log10 * Math.log2(10)
            : 0;

        // Check breach records
        const breach = await checkBreach(password);

        const failedChecks = Object.values(checks)
            .filter(value => !value).length;

        const leaked = breach.status === "Leaked";

        const finalScore = calculateFinalScore(
            zxcvbnScore,
            failedChecks,
            patterns,
            leaked
        );

        const strengths = [
            "Very Weak",
            "Weak",
            "Fair",
            "Strong",
            "Very Strong"
        ];

        // Display strength
        document.getElementById("strength").textContent =
            leaked ? "Compromised Password" : strengths[finalScore];

        updateStrengthColor(finalScore, leaked);

        // Display score
        document.getElementById("score").textContent =
            "Security Score: " + finalScore + " / 4";

        // Display entropy
        document.getElementById("entropy").textContent =
            entropy.toFixed(2);

        // Display estimated crack time
        document.getElementById("crackTime").textContent =
            z
                ? z.crack_times_display.offline_slow_hashing_1e4_per_second
                : "Unavailable";

        // Display breach status
        if (breach.status === "Leaked") {
            breachBox.className = "breach-warning";

            breachBox.textContent =
                "⚠ PASSWORD LEAKED — Found " +
                breach.count.toLocaleString() +
                " times in known breach records. Do not use it.";

        } else if (breach.status === "Not Found") {
            breachBox.className = "breach-safe";

            breachBox.textContent =
                "✓ NO KNOWN BREACH FOUND — No match was found in the database checked. This does not guarantee safety.";

        } else {
            breachBox.className = "breach-unknown";

            breachBox.textContent =
                "! BREACH CHECK UNAVAILABLE — Please try again later.";
        }

        // Display security checks
        const checkItems = Object.entries(checks).map(
            ([name, passed]) =>
                (passed ? "✓ " : "✗ ") + name
        );

        displayList(
            "checks",
            checkItems,
            "No checks available."
        );

        // Display detected patterns
        displayList(
            "patterns",
            patterns,
            "No common patterns detected."
        );

        // Display recommendations
        const suggestions = getSuggestions(
            checks,
            patterns,
            leaked,
            zxcvbnScore
        );

        displayList(
            "suggestions",
            suggestions,
            "All current checks passed! Continue using unique passwords."
        );

        // Show report
        resultBox.scrollIntoView({
            behavior: "smooth",
            block: "start"
        });

    } catch (error) {
        breachBox.className = "breach-unknown";
        breachBox.textContent =
            "Analysis error. Please try again.";

        console.error("Analysis error:", error);

    } finally {
        analysisRunning = false;

        if (analyzeButton) {
            analyzeButton.disabled = false;
            analyzeButton.innerHTML =
                'Analyze Password <span>→</span>';
        }
    }
}
