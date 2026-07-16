from __future__ import annotations

from .base import Profile, ProfileInfo
from .companies_house_legacy_v1 import CompaniesHouseLegacyV1Profile
from .companies_house_v2 import CompaniesHouseV2Profile
from .generic_v2 import GenericV2Profile

PROFILES: dict[str, Profile] = {
    "generic-v2": GenericV2Profile(),
    "companies-house-v2": CompaniesHouseV2Profile(),
    "companies-house-legacy-v1": CompaniesHouseLegacyV1Profile(),
}

__all__ = ["PROFILES", "Profile", "ProfileInfo"]
