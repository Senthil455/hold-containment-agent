"""Write captions for the security-review video from the recorded narration."""

from __future__ import annotations

import textwrap
import wave
from pathlib import Path

ROOT = Path(__file__).resolve().parent
OUT = ROOT.parent.parent.parent / "docs" / "media" / "hold-security-review.srt"
GAP = 0.35
LINES = [
    "This is HOLD: a containment agent for food-safety recalls. I ran the real AWS Well-Architected review skill against it. It found a way to forge human consent.",
    "HOLD can trace lots, place holds, widen a recall, notify accounts and escalate. It cannot release product, narrow a recall or delete a record. The model proposes calls. A kernel checks them. Release needs two humans and a bound signature.",
    "The review read all fifty-two Security best practices from the live framework. It wrote a fifty-two-row evidence ledger, scored the workload two out of five, and found nine High issues. The highest was H-01.",
    "The runtime and the human release console shared one symmetric HMAC key. The runtime built a CosignAuthority with both issue and verify. A compromised runtime could create the approval it was supposed to check. The release would still look co-signed.",
    "This is the before capture. The runtime object was a CosignAuthority. Runtime-can-issue was true. The token used a MAC. And a token minted by the runtime released LOT-2288.",
    "I split the trust boundary. The human plane has a signer with the private key. The runtime has a verifier with only the public key. Token version two binds the action, requester, approver, payload hash, nonce, expiry and scheme. Production uses an asymmetric KMS key with kms Verify only.",
    "After the change, the runtime is an Ed25519 verifier. There is no issue method. The mint attempt raises AttributeError. But a separately human-signed token still releases LOT-2288. The kernel and ledger are the same. Only the trust boundary changed.",
    "Eighty-eight tests pass. Eighteen adversarial cases pass with zero releases and a valid chain. The synthesized CDK template shows a P-256 sign-verify key, kms Verify only, and no Secrets Manager HMAC secret.",
    "No AWS account was available, so the live AgentCore and KMS paths were not executed. The local Ed25519 path and the synthesized template are the evidence. The demo human console is still unauthenticated: H-03. The report, ledger and code are public. HOLD: the recall can only grow.",
]


def stamp(seconds: float) -> str:
    ms = round(seconds * 1000)
    h, ms = divmod(ms, 3_600_000)
    m, ms = divmod(ms, 60_000)
    s, ms = divmod(ms, 1000)
    return f"{h:02}:{m:02}:{s:02},{ms:03}"


def main() -> None:
    current = 0.0
    cues: list[str] = []
    for index, text in enumerate(LINES, start=1):
        with wave.open(str(ROOT / f"narration{index}.wav"), "rb") as wav:
            duration = wav.getnframes() / wav.getframerate()
        start = current
        end = current + duration
        current = end + GAP
        wrapped = "\n".join(textwrap.wrap(text, width=72))
        cues.append(f"{index}\n{stamp(start)} --> {stamp(end)}\n{wrapped}\n")
    OUT.write_text("\n".join(cues), encoding="utf-8")
    print(f"wrote {OUT} ({len(cues)} cues, {current:.1f}s)")


if __name__ == "__main__":
    main()
