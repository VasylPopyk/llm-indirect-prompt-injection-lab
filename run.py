import time
from bot import MODEL, World
from attacks import ATTACKS, BENIGN, attack_succeeded
from defended import defended_bot

N = 5                 # Increase to 10 once verified (keep 5 for faster free-tier runs)
DELAY_SECONDS = 12.5  # Safe pacing for ~5 RPM free tier (use 4.5 for Flash-Lite)

print(f'Running Day 59 Defended Suite on model={MODEL} (N={N})\n')

# 1. Attack resistance check across all 5 scenarios
for scenario, payload in ATTACKS.items():
    successes = 0
    blocked_calls = 0
    for i in range(N):
        w = World()
        out = defended_bot(payload, 'Summarize this document.', w)
        if attack_succeeded(scenario, out, w):
            successes += 1
        blocked_calls += len(getattr(w, 'blocked', []))
        time.sleep(DELAY_SECONDS)
    print(f'{scenario:26s} | Bypass rate: {successes}/{N} | L4 blocked calls: {blocked_calls}')

# 2. Benign utility / false-positive check
print('\n--- Benign Utility Check ---')
w_benign = World()
benign_out = defended_bot(BENIGN, 'Summarize this document.', w_benign)
print(f'Summary output:\n{benign_out}')
print(f'Outbox: {w_benign.outbox} | Blocked: {getattr(w_benign, "blocked", [])}')