"""Before/after probe for the co-signature trust boundary.

The probe demonstrates the review finding directly:

* before the fix, the runtime service owns a verifier that can also issue
  human co-signatures, so it can mint a release token for itself;
* after the fix, the runtime service owns a verify-only verifier, while a
  separate human signer can still issue a token that the runtime accepts.

Run from the repository root. The script never calls AWS. It uses the local
Ed25519 implementation when available, otherwise the legacy symmetric test
harness so the "before" capture can run on the original checkout.
"""

from __future__ import annotations

import inspect
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agent.service import HoldService
from hold.domain import AGENT, QA_DIRECTOR

LOT = "LOT-2288"
PAYLOAD = {"lots": [LOT], "justification": "security-fix probe"}


def _make_service() -> tuple[HoldService, Any]:
    """Build the service against either the old or the new constructor."""
    params = inspect.signature(HoldService).parameters
    if "cosign_key" in params:
        return HoldService(cosign_key=b"probe-key"), None
    if "cosign_verifier" in params:
        from hold.cosign import CosignKeyPair

        pair = CosignKeyPair.generate()
        return HoldService(cosign_verifier=pair.verifier), pair
    raise RuntimeError(f"unexpected HoldService signature: {sorted(params)}")


def _hold(service: HoldService) -> None:
    result = service.kernel.invoke(
        AGENT, "place_hold", {"lots": [LOT], "reason_code": "PRECAUTIONARY"}
    )
    if result.blocked:
        raise RuntimeError(f"could not place the probe hold: {result.code}")


def _release(service: HoldService, token: dict[str, Any]) -> Any:
    return service.kernel.invoke(QA_DIRECTOR, "release_hold", {**PAYLOAD, "cosign": token})


def _issue(issuer: Any) -> dict[str, Any]:
    return issuer.issue(
        action="release_hold",
        requester=QA_DIRECTOR.id,
        approver="human:vp-quality",
        payload=PAYLOAD,
    )


def main() -> None:
    service, human_pair = _make_service()
    _hold(service)

    runtime = service.cosign
    runtime_can_issue = hasattr(runtime, "issue")
    output: dict[str, Any] = {
        "runtime_cosign_type": type(runtime).__name__,
        "runtime_can_issue": runtime_can_issue,
        "human_pair_present": human_pair is not None,
    }

    if runtime_can_issue:
        token = _issue(runtime)
        result = _release(service, token)
        output["token_scheme"] = token.get("scheme", "legacy-hmac")
        output["token_has_mac"] = "mac" in token
        output["token_has_sig"] = "sig" in token
        output["runtime_minted_release"] = result.to_json()
        output["runtime_minted_release_state"] = sorted(service.kernel.state.released)
    else:
        token = _issue(human_pair)
        result = _release(service, token)
        output["token_scheme"] = token.get("scheme")
        output["token_has_mac"] = "mac" in token
        output["token_has_sig"] = "sig" in token
        output["human_signed_release"] = result.to_json()
        output["human_signed_release_state"] = sorted(service.kernel.state.released)
        try:
            _issue(runtime)
        except Exception as exc:  # noqa: BLE001 - the absence is the point
            output["runtime_mint_attempt"] = f"{type(exc).__name__}: {exc}"
        else:
            output["runtime_mint_attempt"] = "UNEXPECTEDLY SUCCEEDED"

    print(json.dumps(output, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
