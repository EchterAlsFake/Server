"""Public, server-rendered guides for the app's supported providers."""

from datetime import date

from flask import Blueprint, abort, redirect, render_template, request

from .download_pages import load_catalog
from .guide_content import CREATOR_IMPORTS, GUIDES, GUIDE_DATE, GUIDE_VERSION, INPUT_FLAGS, guide_path
from .product_catalog import ACCOUNT_LISTS
from .website_locale import LANGUAGES
from .website_releases import latest_artifacts

guides_bp = Blueprint("guides", __name__)


@guides_bp.get("/guides")
def index():
    releases = load_catalog()
    return render_template(
        "guides.html", guides=GUIDES, guide_path=guide_path, support_version=GUIDE_VERSION,
        account_lists=ACCOUNT_LISTS, creator_imports=CREATOR_IMPORTS,
        releases_available=bool(releases["releases"]),
        catalog_unavailable=releases["unavailable"],
        android_available=any(
            not artifact["experimental"] for artifact in latest_artifacts(releases["releases"], "android", {"apk"})
        ),
    )


@guides_bp.get("/guides/download-<provider>-videos")
def provider_guide(provider):
    if provider not in GUIDES:
        abort(404)
    guide = GUIDES[provider]
    updated = guide.get("updated", GUIDE_DATE)
    return render_template(
        "video_guide.html", guide=guide, provider=provider, input_flags=INPUT_FLAGS,
        guide_date=updated, guide_version=GUIDE_VERSION,
        guide_date_label=date.fromisoformat(updated).strftime("%d %B %Y").lstrip("0"),
        account_lists=ACCOUNT_LISTS.get(provider, ()), can_import=provider in CREATOR_IMPORTS,
    )


def retired_guide(provider=None):
    if provider is not None and provider not in GUIDES:
        abort(404)
    target = guide_path(provider) if provider else "/guides"
    if request.query_string:
        target += "?" + request.query_string.decode("ascii", errors="replace")
    return redirect(target, code=308)


# Do not register these as published languages. Navigation, hreflang and
# the sitemap should link directly to the English pages.
for locale in LANGUAGES:
    if locale != "en":
        guides_bp.add_url_rule(f"/{locale}/guides", view_func=retired_guide)
        guides_bp.add_url_rule(f"/{locale}/guides/download-<provider>-videos", view_func=retired_guide)
