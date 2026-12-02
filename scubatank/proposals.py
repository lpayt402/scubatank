"""Draft operator review proposals from retained upstream tier-zero properties."""


def draft_supplemental(bundle):
    proposals = []
    for entity in sorted(bundle["entities"], key=lambda entity: entity["id"]):
        properties = entity.get("properties", {})
        if entity["kind"] != "ADGroup" or properties.get("correlation_excluded"):
            continue
        if properties.get("isTierZero") is not True and properties.get("bloodhound_is_tier_zero") is not True:
            continue
        proposals.append({"subject_id": entity["id"], "predicate": "ad_control_plane",
                          "value": True, "confirmed": False})
    return {"schema_version": "1.0.0", "description":
            "Draft only. Review each tier-zero group and add a dated operator fact only after confirmation.",
            "entities": [], "facts": [], "identity_links": [], "proposals": proposals}
