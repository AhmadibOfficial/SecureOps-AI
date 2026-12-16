"""Offline Keycloak metadata contract verification; never accesses the network."""
from __future__ import annotations

import argparse
from secureops.provider_contract import (
    read_public_metadata, validate_keycloak_metadata,
    read_public_jwks, validate_public_jwks,
)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Validate operator-provided public Keycloak OIDC metadata offline."
    )
    parser.add_argument("--metadata-file", required=True)
    parser.add_argument("--issuer", required=True)
    parser.add_argument(
        "--jwks-file",
        help="Approved public JWKS snapshot (optional; no provider network access)",
    )
    args = parser.parse_args()
    try:
        document = read_public_metadata(args.metadata_file)
        validate_keycloak_metadata(document, args.issuer)
        if args.jwks_file:
            public_jwks = read_public_jwks(args.jwks_file)
            validate_public_jwks(public_jwks)
    except (OSError, ValueError, TypeError, UnicodeError):
        print("FAIL: public OIDC provider metadata does not meet the approval contract")
        return 1
    print("PASS: offline Keycloak contract only; live federation and hosting NOT authorized")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
