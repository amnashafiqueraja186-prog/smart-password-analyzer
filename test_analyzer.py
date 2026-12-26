
from analyzer import analyze_password

password = "River@Moon2026!"

result = analyze_password(password)

print("\n===== SMART PASSWORD ANALYZER =====")

print("\nPassword Strength:", result["strength"])

print("Security Score:", result["score"], "/ 4")

print("Estimated Entropy:", result["entropy"], "bits")

print("Estimated Cracking Time:", result["crack_time"])

print("\n----- SECURITY CHECKS -----")

for name, passed in result["checks"].items():
    status = "Passed" if passed else "Not Passed"
    print(name, ":", status)

print("\n----- DETECTED PATTERNS -----")

if result["patterns"]:
    for pattern in result["patterns"]:
        print("-", pattern)
else:
    print("No common patterns detected.")

print("\n----- IMPROVEMENT SUGGESTIONS -----")

if result["suggestions"]:
    for suggestion in result["suggestions"]:
        print("-", suggestion)
else:
    print("No suggestions.")

print("\n================================")
