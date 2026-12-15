"""Offline Keycloak metadata contract verification; never accesses the network."""
from __future__ import annotations

import argparse
from secureops.provider_contract import read_public_metadata, validate_keycloak_metadata


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Validate operator-provided public Keycloak OIDC metadata offline."
    )
    parser.add_argument("--metadata-file", required=True)
    parser.add_argument("--issuer", required=True)
    args = parser.parse_args()
    try:
        document = read_public_metadata(args.metadata_file)
        validate_keycloak_metadata(document, args.issuer)
    except (OSError, ValueError, TypeError):
        print("FAIL: public OIDC provider metadata does not meet the approval contract")
        return 1
    print("PASS: offline provider metadata contract; provider approval NOT granted")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
