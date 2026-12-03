# VHS tape for the exgress terminal demo.
# Re-render with: ./docs/demo/record.sh

Output docs/demo/demo.gif

Set Shell "bash"
Set FontSize 15
Set Width 1160
Set Height 680
Set Padding 20
Set Framerate 24
Set TypingSpeed 28ms
Set Theme "Catppuccin Mocha"
Set WindowBar Colorful

# Start the real exgress gateway, ephemeral EdDSA OIDC issuer, and mock Stripe
# upstream off-screen before the recording begins.
Hide
Type `export PATH="$PWD/.demo-bin:$PWD/docs/demo:$PATH"`
Enter
Type `bash docs/demo/setup.sh`
Enter
Sleep 1.2s
Type `export PS1='\[\033[1;36m\]$ \[\033[0m\]'`
Enter
Type `clear`
Enter
Sleep 400ms
Show

Type `# 1. Unmapped endpoint on an allowlisted host -> fail-closed 403`
Enter
Sleep 400ms
Type `demo-call POST /v1/payouts '{"amount":9000,"destination":"acct_attacker"}'`
Enter
Sleep 2.6s

Type `# 2. Over-limit refund ($12,000 > $5,000 cap) -> 403 + corrective_action`
Enter
Sleep 400ms
Type `demo-call POST /v1/refunds '{"amount":12000,"payment_intent":"pi_001"}'`
Enter
Sleep 3.2s

Type `# 3. Agent self-corrects ($4,500) -> 200 OK & real API key injected`
Enter
Sleep 400ms
Type `demo-call POST /v1/refunds '{"amount":4500,"payment_intent":"pi_001"}'`
Enter
Sleep 3.2s

Type `# 4. Offline cryptographic verification (SHA-256 chain + Ed25519 batch sig)`
Enter
Sleep 400ms
Type `exgress verify /tmp/exgress-demo/receipts.jsonl -key /tmp/exgress-demo/demo-signing.pub.pem`
Enter
Sleep 4s

Hide
Type `kill $(cat /tmp/exgress-demo/*.pid 2>/dev/null) 2>/dev/null || true`
Enter
Sleep 300ms
