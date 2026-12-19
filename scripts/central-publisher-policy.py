#!/usr/bin/env python3
"""Dependency-free P5 target policy shared by central publishing and its audit."""

from importlib import import_module

fleet_policy = import_module("fleet-policy")


CENTRAL_PUBLISHER_REPOSITORY = "pgextwin/build"
CENTRAL_PUBLISHER_PATH = "metadata/central-publisher.json"


def validate_central_publisher_policy(policy):
    fleet_policy.require(isinstance(policy, dict)
            and set(policy) == {"schemaVersion", "repository", "enabled", "reason"}
            and type(policy["schemaVersion"]) is int and policy["schemaVersion"] == 1
            and policy["repository"] == CENTRAL_PUBLISHER_REPOSITORY
            and policy["enabled"] is True
            and policy["reason"] == "Central Publisher enabled",
            "invalid or disabled central Publisher policy")
    return policy


def central_publisher_scope(fleet, policy, *, armed_repository):
    """Derive the central scope with explicit P5; this does not authorize Release."""
    rows = fleet_policy.validate_registry(fleet)
    fleet_policy.require(CENTRAL_PUBLISHER_REPOSITORY not in rows,
            "central Publisher cannot be a persistent fleet row")
    fleet_policy.require(rows.get(armed_repository, {}).get("reason") == "Central publication enabled",
            "extension is not opted into central publication")
    validate_central_publisher_policy(policy)
    return {
        **fleet,
        "entries": [
            *fleet["entries"],
            {
                "repository": CENTRAL_PUBLISHER_REPOSITORY,
                "mode": "BUILD",
                "scheduleUtc": fleet["scheduleUtc"],
                "candidateEnabled": True,
                "releasePolicy": fleet["releasePolicy"],
                "reason": "Central Publisher enabled",
            },
        ],
    }
