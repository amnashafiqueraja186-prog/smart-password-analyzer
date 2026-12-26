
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


async function checkPassword() {

    const password = document.getElementById("password").value;
    const resultBox = document.getElementById("result");
    const breachBox = document.getElementById("breachResult");

    if (!password) {
        alert("Please enter a password.");
        return;
    }

    resultBox.hidden = false;
    breachBox.className = "breach-unknown";
    breachBox.textContent = "Checking known data breaches...";

    try {
        const response = await fetch("/analyze", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({ password: password })
        });

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.error || "Analysis failed.");
        }

        document.getElementById("strength").textContent =
            data.strength;

        document.getElementById("score").textContent =
            "Security Score: " + data.score + " / 4";

        document.getElementById("entropy").textContent =
            data.entropy;

        document.getElementById("crackTime").textContent =
            data.crack_time;


        if (data.breach_status === "Leaked") {

            breachBox.className = "breach-warning";

            breachBox.textContent =
                "⚠ PASSWORD LEAKED — This password appeared " +
                Number(data.breach_count).toLocaleString() +
                " times in known breach records. Do not use it.";

        } else if (data.breach_status === "Not Found") {

            breachBox.className = "breach-safe";

            breachBox.textContent =
                "✓ NO KNOWN BREACH FOUND — No match was found " +
                "in the database checked. This does not guarantee safety.";

        } else {

            breachBox.className = "breach-unknown";

            breachBox.textContent =
                "! BREACH CHECK UNAVAILABLE — Check your internet " +
                "connection and try again.";

        }


        const checksList = document.getElementById("checks");
        checksList.replaceChildren();

        for (const [name, passed] of Object.entries(data.checks)) {

            const item = document.createElement("li");

            item.textContent =
                (passed ? "✓ " : "✗ ") + name;

            item.className = passed ? "passed" : "failed";

            checksList.appendChild(item);
        }


        const patternsList = document.getElementById("patterns");
        patternsList.replaceChildren();

        if (data.patterns.length === 0) {

            const item = document.createElement("li");
            item.textContent = "No common patterns detected.";
            patternsList.appendChild(item);

        } else {

            data.patterns.forEach(pattern => {
                const item = document.createElement("li");
                item.textContent = pattern;
                patternsList.appendChild(item);
            });
        }


        const suggestionsList = document.getElementById("suggestions");
        suggestionsList.replaceChildren();

        if (data.suggestions.length === 0) {

            const item = document.createElement("li");
            item.textContent = "All current checks passed!";
            suggestionsList.appendChild(item);

        } else {

            data.suggestions.forEach(suggestion => {
                const item = document.createElement("li");
                item.textContent = suggestion;
                suggestionsList.appendChild(item);
            });
        }

        resultBox.scrollIntoView({
            behavior: "smooth",
            block: "start"
        });

    } catch (error) {

        breachBox.className = "breach-unknown";
        breachBox.textContent = "Error: " + error.message;

    }
}
